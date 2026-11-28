import { access, mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { Environment } from '@owerva/schema';
import {
  defaultDnsResolver,
  evaluateScopePolicy,
  validateResolvedAddress,
  type BudgetTracker,
  type DnsResolver,
  type ScopePolicy,
} from '@owerva/scope';
import { launch as launchChrome, type LaunchedChrome } from 'chrome-launcher';
import lighthouse from 'lighthouse';
import {
  computeMedianAndSpread,
  normalizeLighthouseLhr,
  type NormalizedLighthouseOutput,
} from './normalize.js';

export interface ChromeLauncherAdapter {
  launch(options: {
    chromePath?: string;
    userDataDir: string;
    chromeFlags: string[];
  }): Promise<Pick<LaunchedChrome, 'port' | 'kill'>>;
}

export type LighthouseRunnerFn = (
  url: string,
  flags: {
    port: number;
    output: 'json';
    logLevel: 'error';
    onlyCategories: string[];
  },
) => Promise<{ lhr: unknown } | undefined>;

export interface RunLighthouseAuditOptions {
  readonly runId: string;
  readonly targetUrl: string;
  readonly environment: Environment;
  readonly policy: ScopePolicy | null | undefined;
  readonly budget: BudgetTracker;
  readonly resolver?: DnsResolver;
  readonly chromePath?: string;
  readonly timeoutMs?: number;
  readonly runs?: number;
  readonly chromeLauncher?: ChromeLauncherAdapter;
  readonly lighthouseRunner?: LighthouseRunnerFn;
  readonly recordEvidence: (input: {
    readonly kind: 'metrics';
    readonly mime: string;
    readonly content: string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }) => Promise<{ id: string }>;
  readonly signal?: AbortSignal;
}

export type RunLighthouseAuditResult =
  | {
      readonly outcome: 'completed';
      readonly normalized: NormalizedLighthouseOutput;
      readonly rawEvidenceIds: readonly string[];
      readonly metricSpreads: Readonly<
        Record<string, { median: number; min: number; max: number; spread: number }>
      >;
    }
  | {
      readonly outcome: 'not-tested' | 'scanner-error';
      readonly reason: string;
    };

const DEFAULT_TIMEOUT_MS = 45_000;

const defaultChromeLauncher: ChromeLauncherAdapter = {
  launch: (opts) =>
    launchChrome({
      ...(opts.chromePath ? { chromePath: opts.chromePath } : {}),
      userDataDir: opts.userDataDir,
      chromeFlags: opts.chromeFlags,
    }),
};

const defaultLighthouseRunner: LighthouseRunnerFn = async (url, flags) => {
  const result = await lighthouse(url, flags);
  return result ? { lhr: result.lhr } : undefined;
};

function redactLhrForStorage(lhr: unknown): string {
  if (typeof lhr !== 'object' || lhr === null) {
    return JSON.stringify(lhr);
  }
  const cloned = JSON.parse(JSON.stringify(lhr)) as Record<string, unknown>;
  if (typeof cloned.configSettings === 'object' && cloned.configSettings !== null) {
    const cs = cloned.configSettings as Record<string, unknown>;
    if ('extraHeaders' in cs) {
      cs.extraHeaders = '[REDACTED]';
    }
  }
  return JSON.stringify(cloned);
}

/**
 * Runs Lighthouse against an approved target in an isolated headless Chrome process.
 * Enforces scope policy, DNS/IP checks, budget ceilings, and guaranteed Chrome disposal.
 */
export async function runLighthouseAudit(
  options: RunLighthouseAuditOptions,
): Promise<RunLighthouseAuditResult> {
  const {
    runId,
    targetUrl,
    environment,
    policy,
    budget,
    resolver = defaultDnsResolver,
    chromePath,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    runs = 1,
    chromeLauncher = defaultChromeLauncher,
    lighthouseRunner = defaultLighthouseRunner,
    recordEvidence,
    signal,
  } = options;

  if (!policy) {
    return {
      outcome: 'not-tested',
      reason: 'Scope policy unavailable for Lighthouse (fail closed)',
    };
  }

  if (signal?.aborted || budget.cancelled) {
    return {
      outcome: 'not-tested',
      reason: 'Aborted or budget exhausted before Lighthouse launch',
    };
  }

  const decision = evaluateScopePolicy(policy, targetUrl);
  if (!decision.allowed) {
    return {
      outcome: 'not-tested',
      reason: decision.reason,
    };
  }

  try {
    const resolved = await resolver(decision.url.hostname);
    if (resolved.length === 0) {
      return {
        outcome: 'scanner-error',
        reason: `DNS resolution returned no addresses for '${decision.url.hostname}'`,
      };
    }
    for (const entry of resolved) {
      const addrCheck = validateResolvedAddress(entry.address, policy);
      if (!addrCheck.allowed) {
        return {
          outcome: 'not-tested',
          reason: addrCheck.reason,
        };
      }
    }
  } catch (err) {
    return {
      outcome: 'scanner-error',
      reason: `DNS resolution failed for '${decision.url.hostname}': ${
        err instanceof Error ? err.message : String(err)
      }`,
    };
  }

  const runCount = Math.max(1, Math.min(3, runs));
  const rawEvidenceIds: string[] = [];
  const normalizedRuns: NormalizedLighthouseOutput[] = [];

  for (let i = 0; i < runCount; i += 1) {
    if (signal?.aborted || budget.cancelled) {
      return {
        outcome: 'not-tested',
        reason: 'Aborted or budget exhausted during Lighthouse execution',
      };
    }

    const reqBudget = budget.reserveRequest('navigation');
    if (!reqBudget.allowed) {
      return {
        outcome: reqBudget.outcome,
        reason: reqBudget.reason,
      };
    }

    if (chromePath) {
      try {
        await access(chromePath);
      } catch {
        return {
          outcome: 'scanner-error',
          reason: `Chrome executable not found at '${chromePath}'`,
        };
      }
    }

    const tempProfileDir = await mkdtemp(path.join(os.tmpdir(), 'owerva-lh-'));
    let chrome: Pick<LaunchedChrome, 'port' | 'kill'> | undefined;

    try {
      chrome = await chromeLauncher.launch({
        ...(chromePath ? { chromePath } : {}),
        userDataDir: tempProfileDir,
        chromeFlags: [
          '--headless=new',
          '--no-first-run',
          '--no-default-browser-check',
          '--disable-background-networking',
        ],
      });

      const controller = new AbortController();
      const timer = setTimeout(() => {
        controller.abort(new Error(`Lighthouse timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      const onAbort = () => controller.abort(signal?.reason);
      signal?.addEventListener('abort', onAbort, { once: true });

      let runnerResult: { lhr: unknown } | undefined;
      try {
        runnerResult = await Promise.race([
          lighthouseRunner(decision.normalized, {
            port: chrome.port,
            output: 'json',
            logLevel: 'error',
            onlyCategories: ['performance'],
          }),
          new Promise<never>((_resolve, reject) => {
            if (controller.signal.aborted) {
              reject(controller.signal.reason ?? new Error('Lighthouse aborted'));
              return;
            }
            controller.signal.addEventListener(
              'abort',
              () => reject(controller.signal.reason ?? new Error('Lighthouse aborted')),
              { once: true },
            );
          }),
        ]);
      } finally {
        clearTimeout(timer);
        signal?.removeEventListener('abort', onAbort);
      }

      if (!runnerResult || runnerResult.lhr === undefined) {
        return {
          outcome: 'scanner-error',
          reason: 'Lighthouse returned an empty LHR payload',
        };
      }

      const redactedJson = redactLhrForStorage(runnerResult.lhr);
      const byteCheck = budget.recordBytes(Buffer.byteLength(redactedJson, 'utf8'));
      if (!byteCheck.allowed) {
        return {
          outcome: byteCheck.outcome,
          reason: byteCheck.reason,
        };
      }

      const rawEv = await recordEvidence({
        kind: 'metrics',
        mime: 'application/json',
        content: redactedJson,
        source: 'lighthouse',
        sourceVersion: '1.0.0',
        hint: `lighthouse-run-${i + 1}`,
      });
      rawEvidenceIds.push(rawEv.id);

      const normalized = normalizeLighthouseLhr({
        runId,
        targetId: targetUrl,
        url: decision.normalized,
        environment,
        evidenceIds: [rawEv.id],
        rawLhr: runnerResult.lhr,
      });
      normalizedRuns.push(normalized);
    } catch (err) {
      if (signal?.aborted) {
        return {
          outcome: 'not-tested',
          reason: 'Lighthouse aborted by cancellation signal',
        };
      }
      return {
        outcome: 'scanner-error',
        reason: `Lighthouse execution failed: ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    } finally {
      if (chrome) {
        await Promise.resolve(chrome.kill()).catch(() => {});
      }
      await rm(tempProfileDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  const metricSpreads: Record<
    string,
    { median: number; min: number; max: number; spread: number }
  > = {};
  const allMetricIds = new Set<string>();
  for (const run of normalizedRuns) {
    for (const id of Object.keys(run.metrics)) {
      allMetricIds.add(id);
    }
  }
  for (const metricId of allMetricIds) {
    const vals = normalizedRuns
      .map((r) => r.metrics[metricId]?.valueMsOrUnit)
      .filter((v): v is number => v !== undefined);
    if (vals.length > 0) {
      metricSpreads[metricId] = computeMedianAndSpread(vals);
    }
  }

  // Use median-closest or primary run's normalized output
  const primary = normalizedRuns[0]!;
  return {
    outcome: 'completed',
    normalized: primary,
    rawEvidenceIds,
    metricSpreads,
  };
}
