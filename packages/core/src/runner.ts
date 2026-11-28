import { createHash, randomBytes } from 'node:crypto';
import { mkdir, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  openApprovedPage,
  type BrowserLauncher,
} from '@owerva/browser';
import { saveConfigSnapshot, type ResolvedConfig } from '@owerva/config';
import {
  AuditResult,
  AuditRun,
  Evidence,
  RunEvent,
  type CoverageEntry,
  type Finding,
  type RunStage,
  type TestResult,
} from '@owerva/schema';
import {
  BudgetTracker,
  constrainedFetch,
  createScopePolicy,
  evaluateScopePolicy,
  type DnsResolver,
  type PinnedTransport,
  type ScopePolicyOptions,
} from '@owerva/scope';
import {
  type Auditor,
  type AuditorContext,
  type PlannedCheck,
  type RecordEvidenceInput,
} from './auditor.js';
import { computeExitCode, EXIT_CODES, type ExitCode } from './exit-codes.js';
import { createNavigationAuditor } from './navigation-auditor.js';

export const TOOL_VERSION = '0.1.0';

export interface RunAuditOptions {
  readonly resolvedConfig: ResolvedConfig;
  readonly auditors?: readonly Auditor[];
  readonly artifactsRoot?: string;
  readonly signal?: AbortSignal;
  readonly auditorTimeoutMs?: number;
  readonly scopePolicyOptions?: ScopePolicyOptions;
  readonly resolver?: DnsResolver;
  readonly transport?: PinnedTransport;
  readonly browserLauncher?: BrowserLauncher;
  readonly onEvent?: (event: RunEvent) => void;
}

export interface RunAuditOutput {
  readonly run: AuditRun;
  readonly result: AuditResult;
  readonly events: readonly RunEvent[];
  readonly exitCode: ExitCode;
  readonly artifactDir: string;
  readonly isStubCoverageOnly: boolean;
}

export class ConfigValidationError extends Error {
  readonly code = EXIT_CODES.INVALID_CONFIG;
  constructor(message: string) {
    super(message);
    this.name = 'ConfigValidationError';
  }
}

async function writeAtomicFile(
  targetPath: string,
  content: string | Buffer,
): Promise<void> {
  await mkdir(path.dirname(targetPath), { recursive: true });
  const tempPath = `${targetPath}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
  await writeFile(tempPath, content);
  await rename(tempPath, targetPath);
}

function generateRunId(): string {
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  return `run-${stamp}-${randomBytes(4).toString('hex')}`;
}

function resolveSafeArtifactPath(artifactDir: string, relativeKey: string): string {
  const normalized = path.normalize(relativeKey);
  if (
    path.isAbsolute(normalized) ||
    normalized.startsWith('..') ||
    normalized.split(/[\\/]/).includes('..')
  ) {
    throw new Error(`Unsafe evidence relativeKey: '${relativeKey}'`);
  }
  const resolved = path.resolve(artifactDir, normalized);
  const rootWithSep = artifactDir.endsWith(path.sep)
    ? artifactDir
    : `${artifactDir}${path.sep}`;
  if (!resolved.startsWith(rootWithSep)) {
    throw new Error(`Evidence path escapes artifactDir: '${relativeKey}'`);
  }
  return resolved;
}

async function runWithTimeout<T>(
  fn: () => Promise<T>,
  timeoutMs: number,
  signal: AbortSignal,
  onTimeout: () => void,
): Promise<T> {
  if (signal.aborted) {
    throw new Error('Operation cancelled');
  }

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        onTimeout();
        reject(new Error(`Auditor timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    const onAbort = () => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error('Operation cancelled'));
      }
    };
    signal.addEventListener('abort', onAbort, { once: true });

    fn().then(
      (value) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          resolve(value);
        }
      },
      (err) => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          signal.removeEventListener('abort', onAbort);
          reject(err);
        }
      },
    );
  });
}

export async function runAudit(options: RunAuditOptions): Promise<RunAuditOutput> {
  const {
    resolvedConfig,
    artifactsRoot = path.resolve('artifacts'),
    auditorTimeoutMs,
    scopePolicyOptions,
    resolver,
    transport,
    browserLauncher,
    onEvent,
  } = options;
  const config = resolvedConfig.config;

  // Step 1: Validate scope and deadline before scheduling anything
  const policy = createScopePolicy(config, scopePolicyOptions);
  const targetCheck = evaluateScopePolicy(policy, config.target.baseUrl);
  if (!policy || !targetCheck.allowed) {
    throw new ConfigValidationError(
      targetCheck.allowed
        ? 'Invalid scope policy'
        : `Target URL rejected by scope policy: ${targetCheck.reason}`,
    );
  }

  if (config.scope.maxDurationMs <= 0) {
    throw new ConfigValidationError('maxDurationMs must be positive');
  }

  const budget = new BudgetTracker(config.scope);
  const runController = new AbortController();
  const cleanups: Array<() => Promise<void> | void> = [];

  const linkAbort = () => {
    if (!runController.signal.aborted) {
      runController.abort(options.signal?.reason ?? new Error('Run cancelled'));
      budget.cancel('External cancellation signal received');
    }
  };

  if (options.signal) {
    if (options.signal.aborted) {
      linkAbort();
    } else {
      options.signal.addEventListener('abort', linkAbort, { once: true });
    }
  }

  // Step 2: Generate run ID, create artifacts/<runId>/, persist initial manifest & config snapshot
  const runId = generateRunId();
  const artifactDir = path.resolve(artifactsRoot, runId);
  await mkdir(artifactDir, { recursive: true });
  await saveConfigSnapshot(
    resolvedConfig,
    path.join(artifactDir, 'config.snapshot.json'),
  );

  const startedAt = new Date().toISOString();
  const environmentVersions: Record<string, string> = {
    node: process.version,
    platform: process.platform,
  };

  const events: RunEvent[] = [];
  let seqCounter = 0;

  const emitEvent = async (stage: RunStage, message: string): Promise<void> => {
    const event = RunEvent.parse({
      runId,
      seq: seqCounter,
      timestamp: new Date().toISOString(),
      stage,
      message,
    });
    seqCounter += 1;
    events.push(event);
    onEvent?.(event);
  };

  let runState: AuditRun['state'] = 'validating';
  const manifestPath = path.join(artifactDir, 'manifest.json');
  const resultsPath = path.join(artifactDir, 'results.json');
  const eventsPath = path.join(artifactDir, 'events.json');

  const writeManifest = async (
    plannedWork: AuditRun['plannedWork'],
    resultIds: string[],
    finishedAt?: string,
  ) => {
    const manifest = AuditRun.parse({
      runId,
      configDigest: resolvedConfig.digest,
      toolVersion: TOOL_VERSION,
      environmentVersions,
      startedAt,
      ...(finishedAt !== undefined ? { finishedAt } : {}),
      state: runState,
      plannedWork,
      resultIds,
    });
    await writeAtomicFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
    return manifest;
  };

  let plannedWork = { totalTargets: 1, totalRules: 0, totalChecks: 0 };
  const collectedResults: TestResult[] = [];
  const collectedFindings: Finding[] = [];
  const collectedCoverage: CoverageEntry[] = [];
  const collectedArtifacts: Evidence[] = [];
  let evidenceCounter = 0;
  let hadAuditorFailure = false;
  let hadAuditorSuccess = false;

  let output: RunAuditOutput | undefined;
  let primaryError: unknown;
  let cleanupError: unknown;

  try {
    await writeManifest(plannedWork, []);
    await emitEvent('init', `Run ${runId} validating config and scope`);

    // Step 3: Transition validating -> discovering -> running
    runState = 'discovering';
    await emitEvent('discover', `Discovering target ${targetCheck.normalized}`);

    const activeAuditors: readonly Auditor[] = options.auditors ?? [
      createNavigationAuditor(),
    ];
    const isStubCoverageOnly =
      activeAuditors.length === 1 &&
      activeAuditors[0]?.id === 'fixture-stub';

    const context: AuditorContext = {
      runId,
      config,
      targetUrl: targetCheck.normalized,
      policy,
      budget,
      fetch: (url, fetchOpts) =>
        constrainedFetch(url, {
          policy,
          budget,
          ...(fetchOpts?.category ? { category: fetchOpts.category } : {}),
          ...(fetchOpts?.method ? { method: fetchOpts.method } : {}),
          ...(fetchOpts?.headers ? { headers: fetchOpts.headers } : {}),
          ...(resolver ? { resolver } : {}),
          ...(transport ? { transport } : {}),
        }),
      openPage: (target, pageSignal) =>
        openApprovedPage(
          target,
          {
            policy,
            budget,
            ...(resolver ? { resolver } : {}),
            ...(browserLauncher ? { browserLauncher } : {}),
          },
          pageSignal,
        ),
      recordEvidence: async (input: RecordEvidenceInput) => {
        evidenceCounter += 1;
        const buf =
          typeof input.content === 'string'
            ? Buffer.from(input.content, 'utf8')
            : input.content;
        const sha256 = createHash('sha256').update(buf).digest('hex');
        const dest = resolveSafeArtifactPath(artifactDir, input.relativeKey);
        await writeAtomicFile(dest, buf);

        const ev = Evidence.parse({
          id: `ev-${runId}-${evidenceCounter}`,
          runId,
          kind: input.kind,
          mime: input.mime,
          bytes: buf.byteLength,
          sha256,
          relativeKey: input.relativeKey,
          redactionStatus: input.redactionStatus ?? 'not-applicable',
          timestamp: new Date().toISOString(),
          source: input.source,
          sourceVersion: input.sourceVersion,
        });
        return ev;
      },
      registerResourceCleanup: (cleanup) => {
        cleanups.push(cleanup);
      },
    };

    const plannedByAuditor = new Map<string, PlannedCheck[]>();
    for (const auditor of activeAuditors) {
      const checks = await auditor.plan(context);
      plannedByAuditor.set(auditor.id, checks);
    }

    const totalChecks = Array.from(plannedByAuditor.values()).reduce(
      (sum, list) => sum + list.length,
      0,
    );
    plannedWork = {
      totalTargets: 1,
      totalRules: totalChecks,
      totalChecks,
    };

    // Mark requested real auditors that are not implemented yet as not-tested (never passed)
    const registeredIds = new Set(activeAuditors.map((a) => a.id));
    const defaultEnv = {
      browser: config.browsers[0] ?? 'chromium',
      viewport: config.viewports[0] ?? { width: 375, height: 812 },
    };
    for (const requestedAuditor of config.auditors) {
      if (!registeredIds.has(requestedAuditor)) {
        collectedCoverage.push({
          targetId: targetCheck.normalized,
          ruleId: `${requestedAuditor}.unimplemented`,
          environment: defaultEnv,
          planned: false,
          outcome: 'not-tested',
          reason: `Auditor '${requestedAuditor}' is not implemented yet`,
        });
      }
    }

    runState = 'running';
    await writeManifest(plannedWork, []);
    await emitEvent(
      'audit',
      `Executing ${activeAuditors.length} auditor(s) with ${totalChecks} planned check(s)`,
    );

    // Step 4: Execute one auditor at a time; validate envelope; preserve successful results
    const effectiveTimeout = auditorTimeoutMs ?? config.scope.maxDurationMs;

    for (const auditor of activeAuditors) {
      if (runController.signal.aborted || budget.cancelled) {
        const planned = plannedByAuditor.get(auditor.id) ?? [];
        for (const check of planned) {
          collectedResults.push({
            ruleId: check.ruleId,
            ruleVersion: check.ruleVersion,
            targetId: check.targetId,
            outcome: 'not-tested',
            evidenceIds: [],
            reason: 'Cancelled before auditor execution',
          });
          collectedCoverage.push({
            targetId: check.targetId,
            ruleId: check.ruleId,
            environment: check.environment,
            planned: true,
            outcome: 'not-tested',
            reason: 'Cancelled before auditor execution',
          });
        }
        continue;
      }

      await emitEvent('audit', `Running auditor '${auditor.id}@${auditor.version}'`);
      const auditorController = new AbortController();
      const onRunAbort = () => auditorController.abort(runController.signal.reason);
      runController.signal.addEventListener('abort', onRunAbort, { once: true });

      try {
        const rawEnvelope = await runWithTimeout(
          () => auditor.run(context, auditorController.signal),
          effectiveTimeout,
          auditorController.signal,
          () => {
            auditorController.abort(new Error(`Auditor '${auditor.id}' timed out`));
          },
        );

        const validated = AuditResult.parse(rawEnvelope);
        collectedResults.push(...validated.results);
        collectedFindings.push(...validated.findings);
        collectedCoverage.push(...validated.coverage);
        collectedArtifacts.push(...validated.artifacts);
        hadAuditorSuccess = true;
      } catch (err) {
        hadAuditorFailure = true;
        const message = err instanceof Error ? err.message : String(err);
        await emitEvent(
          'audit',
          `Auditor '${auditor.id}' failed: ${message}`,
        );

        const planned = plannedByAuditor.get(auditor.id) ?? [];
        const fallbackOutcome =
          runController.signal.aborted ? 'not-tested' : 'scanner-error';
        if (planned.length > 0) {
          for (const check of planned) {
            collectedResults.push({
              ruleId: check.ruleId,
              ruleVersion: check.ruleVersion,
              targetId: check.targetId,
              outcome: fallbackOutcome,
              evidenceIds: [],
              reason: message,
            });
            collectedCoverage.push({
              targetId: check.targetId,
              ruleId: check.ruleId,
              environment: check.environment,
              planned: true,
              outcome: fallbackOutcome,
              reason: message,
            });
          }
        } else {
          collectedResults.push({
            ruleId: `${auditor.id}.execution`,
            ruleVersion: auditor.version,
            targetId: targetCheck.normalized,
            outcome: fallbackOutcome,
            evidenceIds: [],
            reason: message,
          });
        }
      } finally {
        runController.signal.removeEventListener('abort', onRunAbort);
      }
    }

    // Step 5: Transition to analyzing and finalize artifacts atomically
    runState = 'analyzing';
    await emitEvent('report', 'Finalizing audit results and manifest');

    const finalEnvelope = AuditResult.parse({
      runId,
      results: collectedResults,
      findings: collectedFindings,
      coverage: collectedCoverage,
      artifacts: collectedArtifacts,
    });

    if (runController.signal.aborted) {
      runState = 'cancelled';
    } else if (hadAuditorFailure && hadAuditorSuccess) {
      runState = 'partial';
    } else if (hadAuditorFailure) {
      runState = 'failed';
    } else {
      runState = 'completed';
    }

    const finishedAt = new Date().toISOString();
    await emitEvent('finalize', `Run ${runId} finished with state '${runState}'`);

    const resultIds = finalEnvelope.results.map(
      (r, idx) => `${r.ruleId}#${idx}`,
    );
    await writeAtomicFile(
      resultsPath,
      `${JSON.stringify(finalEnvelope, null, 2)}\n`,
    );
    await writeAtomicFile(
      eventsPath,
      `${JSON.stringify(events, null, 2)}\n`,
    );
    const finalManifest = await writeManifest(plannedWork, resultIds, finishedAt);

    const exitCode = computeExitCode({
      runState: finalManifest.state,
      result: finalEnvelope,
    });

    output = {
      run: finalManifest,
      result: finalEnvelope,
      events,
      exitCode,
      artifactDir,
      isStubCoverageOnly,
    };
  } catch (err) {
    primaryError = err;
  } finally {
    if (options.signal) {
      options.signal.removeEventListener('abort', linkAbort);
    }
    // Step 6: Close browser/transport/child resources without swallowing errors
    for (const cleanup of cleanups.splice(0).reverse()) {
      try {
        await cleanup();
      } catch (err) {
        cleanupError ??= err;
      }
    }
  }

  if (primaryError !== undefined) {
    throw primaryError;
  }
  if (cleanupError !== undefined) {
    throw cleanupError;
  }
  return output!;
}
