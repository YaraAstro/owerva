import {
  runApprovedBrowserSession,
  type BrowserSessionScope,
  type PlaywrightPage,
} from '@owerva/browser';
import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';
import { evaluateScopePolicy } from '@owerva/scope';

export const RELIABILITY_RULE_VERSION = '1.0.0';
export const RULE_RELIABILITY_DELAY = 'OWERVA-REL-DELAYED-RESPONSE';
export const RULE_RELIABILITY_SERVER_500 = 'OWERVA-REL-CONTROLLED-500';
export const RULE_RELIABILITY_OFFLINE_ABORT = 'OWERVA-REL-OFFLINE-ABORT';
export const RULE_RELIABILITY_RETRY_RECOVERY = 'OWERVA-REL-RETRY-RECOVERY';
export const RULE_RELIABILITY_DUPLICATE_PREVENTION =
  'OWERVA-REL-DUPLICATE-PREVENTION';

export type FaultKind =
  | 'delayed-response'
  | 'controlled-500'
  | 'offline-abort'
  | 'retry-recovery'
  | 'duplicate-prevention';

export interface ReliabilityScenarioSpec {
  readonly id: string;
  readonly kind: FaultKind;
  readonly endpointPath: string;
  readonly delayMs?: number;
  readonly mockBody?: unknown;
  readonly loadingSelector: string;
  readonly successSelector: string;
  readonly errorSelector: string;
  readonly retrySelector?: string;
  readonly expectedSuccessText?: string;
  readonly expectedErrorText?: string;
  readonly writeTriggerSelector?: string;
  readonly writeStatusSelector?: string;
  readonly allowSyntheticWrite?: boolean;
  readonly permissionReviewed?: boolean;
  readonly cleanupEndpointPath?: string;
}

export interface RecordReliabilityEvidence {
  (input: {
    readonly kind: 'screenshot' | 'network-log' | 'metrics';
    readonly mime: string;
    readonly content: Buffer | string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }): Promise<Evidence>;
}

export interface RunReliabilityAuditInput {
  readonly runId: string;
  readonly targetUrl: string;
  readonly scope: BrowserSessionScope;
  readonly environment?: Environment;
  readonly scenarios: readonly ReliabilityScenarioSpec[];
  readonly captureScreenshots?: boolean;
  readonly timeoutMs?: number;
  readonly recordEvidence: RecordReliabilityEvidence;
  readonly signal?: AbortSignal;
}

export interface ReliabilityScenarioOutcome {
  readonly scenarioId: string;
  readonly kind: FaultKind;
  readonly ruleId: string;
  readonly outcome: 'passed' | 'failed' | 'not-tested' | 'scanner-error';
  readonly reason?: string;
  readonly interceptedRequests: number;
  readonly evidenceIds: readonly string[];
}

export interface RunReliabilityAuditOutput {
  readonly outcome: 'passed' | 'failed' | 'not-tested' | 'scanner-error';
  readonly scenarioOutcomes: readonly ReliabilityScenarioOutcome[];
  readonly results: readonly TestResult[];
  readonly findings: readonly Finding[];
  readonly coverage: readonly CoverageEntry[];
  readonly artifacts: readonly Evidence[];
}

function ruleIdForKind(kind: FaultKind): string {
  switch (kind) {
    case 'delayed-response':
      return RULE_RELIABILITY_DELAY;
    case 'controlled-500':
      return RULE_RELIABILITY_SERVER_500;
    case 'offline-abort':
      return RULE_RELIABILITY_OFFLINE_ABORT;
    case 'retry-recovery':
      return RULE_RELIABILITY_RETRY_RECOVERY;
    case 'duplicate-prevention':
      return RULE_RELIABILITY_DUPLICATE_PREVENTION;
  }
}

interface NetworkTraceRecord {
  readonly url: string;
  readonly method: string;
  readonly phase: string;
  readonly simulatedAction: string;
}

async function waitForLoadingToResolve(
  page: PlaywrightPage,
  loadingSelector: string,
  timeoutMs: number,
): Promise<void> {
  await page.locator(loadingSelector).waitFor({
    state: 'hidden',
    timeout: timeoutMs,
  });
}

function resolveOwnedEndpointUrl(targetUrl: string, endpointPath: string): string {
  const base = new URL(targetUrl);
  const resolved = new URL(endpointPath, base.origin);
  if (resolved.origin !== base.origin) {
    throw new Error(
      `Refused cross-origin endpoint '${resolved.toString()}' (expected origin ${base.origin})`,
    );
  }
  return resolved.toString();
}

export async function runReliabilityAudit(
  input: RunReliabilityAuditInput,
): Promise<RunReliabilityAuditOutput> {
  const environment: Environment = input.environment ?? {
    browser: 'chromium',
    viewport: { width: 1280, height: 720 },
  };
  const timeoutMs = input.timeoutMs ?? 5_000;

  if (!input.scope.policy) {
    const reason = 'Scope policy unavailable (fail closed)';
    return buildBlockedOutput(input, environment, 'not-tested', reason);
  }

  // Step 3: Fixture-only network fault simulation
  if (input.scope.policy.mode !== 'fixture') {
    const reason = `Network fault simulation is restricted to fixture mode (got '${input.scope.policy.mode}')`;
    return buildBlockedOutput(input, environment, 'not-tested', reason);
  }

  const targetDecision = evaluateScopePolicy(input.scope.policy, input.targetUrl);
  if (!targetDecision.allowed) {
    return buildBlockedOutput(
      input,
      environment,
      'not-tested',
      targetDecision.reason,
    );
  }

  const scenarioOutcomes: ReliabilityScenarioOutcome[] = [];
  const results: TestResult[] = [];
  const findings: Finding[] = [];
  const coverage: CoverageEntry[] = [];
  const artifacts: Evidence[] = [];

  for (const scenario of input.scenarios) {
    if (input.signal?.aborted) {
      break;
    }

    const ruleId = ruleIdForKind(scenario.kind);

    if (scenario.kind === 'duplicate-prevention') {
      if (!scenario.allowSyntheticWrite || !scenario.permissionReviewed) {
        const reason =
          'Duplicate prevention synthetic write test requires allowSyntheticWrite=true and permissionReviewed=true';
        scenarioOutcomes.push({
          scenarioId: scenario.id,
          kind: scenario.kind,
          ruleId,
          outcome: 'not-tested',
          reason,
          interceptedRequests: 0,
          evidenceIds: [],
        });
        results.push({
          ruleId,
          ruleVersion: RELIABILITY_RULE_VERSION,
          targetId: input.targetUrl,
          outcome: 'not-tested',
          evidenceIds: [],
          reason,
        });
        coverage.push({
          targetId: input.targetUrl,
          ruleId,
          environment,
          planned: true,
          outcome: 'not-tested',
          reason,
        });
        continue;
      }
    }

    let endpointUrl: string;
    try {
      endpointUrl = resolveOwnedEndpointUrl(input.targetUrl, scenario.endpointPath);
      const epDecision = evaluateScopePolicy(input.scope.policy, endpointUrl);
      if (!epDecision.allowed) {
        throw new Error(epDecision.reason);
      }
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      scenarioOutcomes.push({
        scenarioId: scenario.id,
        kind: scenario.kind,
        ruleId,
        outcome: 'not-tested',
        reason,
        interceptedRequests: 0,
        evidenceIds: [],
      });
      results.push({
        ruleId,
        ruleVersion: RELIABILITY_RULE_VERSION,
        targetId: input.targetUrl,
        outcome: 'not-tested',
        evidenceIds: [],
        reason,
      });
      coverage.push({
        targetId: input.targetUrl,
        ruleId,
        environment,
        planned: true,
        outcome: 'not-tested',
        reason,
      });
      continue;
    }

    const trace: NetworkTraceRecord[] = [];

    const session = await runApprovedBrowserSession(
      {
        browser: environment.browser,
        viewport: environment.viewport,
        run: async (page) => {
          let requestCount = 0;
          let failedReason: string | undefined;
          let actualState = '';
          let expectedState = '';

          await page.route(endpointUrl, async (route) => {
            requestCount += 1;
            const method = route.request().method();

            if (scenario.kind === 'delayed-response') {
              const delayMs = Math.max(50, Math.min(2_000, scenario.delayMs ?? 200));
              trace.push({
                url: endpointUrl,
                method,
                phase: 'delay',
                simulatedAction: `delay ${delayMs}ms -> 200 mock JSON`,
              });
              await new Promise((r) => setTimeout(r, delayMs));
              await route.fulfill({
                status: 200,
                contentType: 'application/json',
                body: JSON.stringify(
                  scenario.mockBody ?? {
                    items: ['Mock Alpha', 'Mock Beta'],
                    datasetVersion: 'mock-v1',
                  },
                ),
              });
              return;
            }

            if (scenario.kind === 'controlled-500') {
              trace.push({
                url: endpointUrl,
                method,
                phase: 'fault',
                simulatedAction: 'fulfill 500',
              });
              await route.fulfill({
                status: 500,
                contentType: 'application/json',
                body: JSON.stringify({ error: 'Controlled simulated 500' }),
              });
              return;
            }

            if (scenario.kind === 'offline-abort') {
              trace.push({
                url: endpointUrl,
                method,
                phase: 'fault',
                simulatedAction: 'abort internetdisconnected',
              });
              await route.abort('internetdisconnected');
              return;
            }

            if (scenario.kind === 'retry-recovery') {
              if (requestCount === 1) {
                trace.push({
                  url: endpointUrl,
                  method,
                  phase: 'initial-fault',
                  simulatedAction: 'fulfill 500',
                });
                await route.fulfill({
                  status: 500,
                  contentType: 'application/json',
                  body: JSON.stringify({ error: 'Transient simulated 500' }),
                });
                return;
              }
              trace.push({
                url: endpointUrl,
                method,
                phase: 'recovery',
                simulatedAction: 'fulfill 200 mock JSON',
              });
              await route.fulfill({
                status: 200,
                contentType: 'application/json',
                body: JSON.stringify(
                  scenario.mockBody ?? {
                    items: ['Recovered Alpha', 'Recovered Beta'],
                    datasetVersion: 'mock-recovered',
                  },
                ),
              });
              return;
            }

            if (scenario.kind === 'duplicate-prevention') {
              trace.push({
                url: endpointUrl,
                method,
                phase: 'synthetic-write',
                simulatedAction: `delay 150ms -> 201 synthetic write #${requestCount}`,
              });
              await new Promise((r) => setTimeout(r, 150));
              await route.fulfill({
                status: 201,
                contentType: 'application/json',
                body: JSON.stringify({
                  ok: true,
                  duplicate: requestCount > 1,
                  count: requestCount,
                }),
              });
              return;
            }

            await route.continue();
          });

          const navRes = await page.goto(input.targetUrl, {
            waitUntil: 'domcontentloaded',
            timeout: timeoutMs,
          });
          if (!navRes) {
            throw new Error(`No response received for ${input.targetUrl}`);
          }

          try {
            if (scenario.kind === 'delayed-response') {
              expectedState =
                'Loading state resolves and mock data renders without error';
              await waitForLoadingToResolve(page, scenario.loadingSelector, timeoutMs);
              await page.locator(scenario.successSelector).waitFor({
                state: 'visible',
                timeout: timeoutMs,
              });
              const text = (await page.locator(scenario.successSelector).textContent()) ?? '';
              if (
                scenario.expectedSuccessText &&
                !text.includes(scenario.expectedSuccessText)
              ) {
                failedReason = `Expected success text '${scenario.expectedSuccessText}', observed '${text.trim()}'`;
                actualState = text.trim() || 'empty success state';
              } else {
                actualState = text.trim();
              }
            } else if (
              scenario.kind === 'controlled-500' ||
              scenario.kind === 'offline-abort'
            ) {
              expectedState =
                'Loading state resolves and a clear error message becomes visible';
              await waitForLoadingToResolve(page, scenario.loadingSelector, timeoutMs);
              await page.locator(scenario.errorSelector).waitFor({
                state: 'visible',
                timeout: timeoutMs,
              });
              const errText =
                (await page.locator(scenario.errorSelector).textContent()) ?? '';
              if (!errText.trim()) {
                failedReason = 'Error container became visible but had empty text';
                actualState = 'empty error text';
              } else if (
                scenario.expectedErrorText &&
                !errText.includes(scenario.expectedErrorText)
              ) {
                failedReason = `Expected error text '${scenario.expectedErrorText}', observed '${errText.trim()}'`;
                actualState = errText.trim();
              } else {
                actualState = errText.trim();
              }
            } else if (scenario.kind === 'retry-recovery') {
              expectedState =
                'Initial fault renders error; retry resolves loading, clears error, and renders recovered data';
              await waitForLoadingToResolve(page, scenario.loadingSelector, timeoutMs);
              await page.locator(scenario.errorSelector).waitFor({
                state: 'visible',
                timeout: timeoutMs,
              });
              const retrySelector = scenario.retrySelector ?? '#retry-btn';
              await page.locator(retrySelector).click();
              await waitForLoadingToResolve(page, scenario.loadingSelector, timeoutMs);
              await page.locator(scenario.errorSelector).waitFor({
                state: 'hidden',
                timeout: timeoutMs,
              });
              await page.locator(scenario.successSelector).waitFor({
                state: 'visible',
                timeout: timeoutMs,
              });
              const recoveredText =
                (await page.locator(scenario.successSelector).textContent()) ?? '';
              if (
                scenario.expectedSuccessText &&
                !recoveredText.includes(scenario.expectedSuccessText)
              ) {
                failedReason = `Expected recovered text '${scenario.expectedSuccessText}', observed '${recoveredText.trim()}'`;
                actualState = recoveredText.trim();
              } else {
                actualState = recoveredText.trim();
              }
            } else if (scenario.kind === 'duplicate-prevention') {
              expectedState =
                'Concurrent/double submit sends at most 1 synthetic write request';
              const trigger = scenario.writeTriggerSelector ?? '#submit-write-btn';
              const statusSel = scenario.writeStatusSelector ?? '#write-status';
              await page.locator(trigger).click();
              await page.locator(trigger).click({ force: true }).catch(() => {});
              await page.waitForTimeout(250);
              const statusText =
                (await page.locator(statusSel).textContent()) ?? '';
              if (requestCount > 1) {
                failedReason = `Duplicate synthetic write detected (${requestCount} POST requests sent)`;
                actualState = `${requestCount} requests`;
              } else {
                actualState = statusText.trim() || 'single synthetic write';
              }
            }
          } catch (err) {
            failedReason = err instanceof Error ? err.message : String(err);
            actualState = failedReason;
          } finally {
            await page.unroute(endpointUrl).catch(() => {});
            if (
              scenario.kind === 'duplicate-prevention' &&
              scenario.cleanupEndpointPath
            ) {
              const cleanupUrl = resolveOwnedEndpointUrl(
                input.targetUrl,
                scenario.cleanupEndpointPath,
              );
              await page.request.post(cleanupUrl).catch(() => {});
            }
          }

          const shouldScreenshot =
            Boolean(failedReason) || input.captureScreenshots === true;
          const screenshot = shouldScreenshot
            ? await page.screenshot({ fullPage: false, animations: 'disabled' })
            : undefined;

          return {
            passed: !failedReason,
            failedReason,
            expectedState,
            actualState,
            requestCount,
            screenshot,
          };
        },
      },
      input.scope,
      input.signal,
    );

    if (session.outcome !== 'completed') {
      scenarioOutcomes.push({
        scenarioId: scenario.id,
        kind: scenario.kind,
        ruleId,
        outcome: session.outcome,
        reason: session.reason,
        interceptedRequests: trace.length,
        evidenceIds: [],
      });
      results.push({
        ruleId,
        ruleVersion: RELIABILITY_RULE_VERSION,
        targetId: input.targetUrl,
        outcome: session.outcome,
        evidenceIds: [],
        reason: session.reason,
      });
      coverage.push({
        targetId: input.targetUrl,
        ruleId,
        environment,
        planned: true,
        outcome: session.outcome,
        reason: session.reason,
      });
      continue;
    }

    const evidenceIds: string[] = [];
    const netLogEv = await input.recordEvidence({
      kind: 'network-log',
      mime: 'application/json',
      content: JSON.stringify(
        {
          scenarioId: scenario.id,
          kind: scenario.kind,
          endpointUrl,
          interceptedRequests: session.value.requestCount,
          trace,
        },
        null,
        2,
      ),
      source: '@owerva/auditor-reliability',
      sourceVersion: RELIABILITY_RULE_VERSION,
      hint: `rel-${scenario.id}`,
    });
    artifacts.push(netLogEv);
    evidenceIds.push(netLogEv.id);

    if (session.value.screenshot) {
      const shotEv = await input.recordEvidence({
        kind: 'screenshot',
        mime: 'image/png',
        content: session.value.screenshot,
        source: '@owerva/auditor-reliability',
        sourceVersion: RELIABILITY_RULE_VERSION,
        hint: `rel-${scenario.id}`,
      });
      artifacts.push(shotEv);
      evidenceIds.push(shotEv.id);
    }

    if (session.value.passed) {
      scenarioOutcomes.push({
        scenarioId: scenario.id,
        kind: scenario.kind,
        ruleId,
        outcome: 'passed',
        interceptedRequests: session.value.requestCount,
        evidenceIds,
      });
      results.push({
        ruleId,
        ruleVersion: RELIABILITY_RULE_VERSION,
        targetId: input.targetUrl,
        outcome: 'passed',
        evidenceIds,
      });
      coverage.push({
        targetId: input.targetUrl,
        ruleId,
        environment,
        planned: true,
        outcome: 'passed',
      });
    } else {
      const reason = session.value.failedReason ?? 'Resilience assertion failed';
      scenarioOutcomes.push({
        scenarioId: scenario.id,
        kind: scenario.kind,
        ruleId,
        outcome: 'failed',
        reason,
        interceptedRequests: session.value.requestCount,
        evidenceIds,
      });
      results.push({
        ruleId,
        ruleVersion: RELIABILITY_RULE_VERSION,
        targetId: input.targetUrl,
        outcome: 'failed',
        evidenceIds,
        reason,
      });
      coverage.push({
        targetId: input.targetUrl,
        ruleId,
        environment,
        planned: true,
        outcome: 'failed',
        reason,
      });
      findings.push({
        observationId: `obs-${input.runId}-rel-${scenario.id}`,
        ruleId,
        ruleVersion: RELIABILITY_RULE_VERSION,
        targetId: input.targetUrl,
        location: { url: input.targetUrl },
        environment,
        severity: 'high',
        confidence: 'high',
        verification: 'verified',
        lifecycle: 'open',
        evidenceIds,
        expected: session.value.expectedState,
        actual: session.value.actualState || reason,
        remediation:
          'Ensure loading states resolve on errors, clear user-facing error messages are displayed, and retry/idempotency controls recover cleanly',
      });
    }
  }

  let overallOutcome: RunReliabilityAuditOutput['outcome'] = 'passed';
  if (scenarioOutcomes.some((s) => s.outcome === 'failed')) {
    overallOutcome = 'failed';
  } else if (scenarioOutcomes.some((s) => s.outcome === 'scanner-error')) {
    overallOutcome = 'scanner-error';
  } else if (
    scenarioOutcomes.length === 0 ||
    scenarioOutcomes.every((s) => s.outcome === 'not-tested')
  ) {
    overallOutcome = 'not-tested';
  }

  return {
    outcome: overallOutcome,
    scenarioOutcomes,
    results,
    findings,
    coverage,
    artifacts,
  };
}

function buildBlockedOutput(
  input: RunReliabilityAuditInput,
  environment: Environment,
  outcome: 'not-tested' | 'scanner-error',
  reason: string,
): RunReliabilityAuditOutput {
  const scenarioOutcomes: ReliabilityScenarioOutcome[] = input.scenarios.map(
    (s) => ({
      scenarioId: s.id,
      kind: s.kind,
      ruleId: ruleIdForKind(s.kind),
      outcome,
      reason,
      interceptedRequests: 0,
      evidenceIds: [],
    }),
  );
  const results: TestResult[] = scenarioOutcomes.map((s) => ({
    ruleId: s.ruleId,
    ruleVersion: RELIABILITY_RULE_VERSION,
    targetId: input.targetUrl,
    outcome,
    evidenceIds: [],
    reason,
  }));
  const coverage: CoverageEntry[] = scenarioOutcomes.map((s) => ({
    targetId: input.targetUrl,
    ruleId: s.ruleId,
    environment,
    planned: true,
    outcome,
    reason,
  }));
  return {
    outcome,
    scenarioOutcomes,
    results,
    findings: [],
    coverage,
    artifacts: [],
  };
}
