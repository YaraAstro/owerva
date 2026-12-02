import type { PageSnapshot } from '@owerva/browser';
import { discoverSite, type CrawlPageOutcome } from '@owerva/crawler';
import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';
import type { Auditor, AuditorContext, PlannedCheck } from './auditor.js';

const NAVIGATION_RULE_ID = 'navigation.page-load';
const NAVIGATION_RULE_VERSION = '1.0.0';

function configuredEnvironments(context: AuditorContext): Environment[] {
  const envs: Environment[] = [];
  for (const browser of context.config.browsers) {
    for (const viewport of context.config.viewports) {
      envs.push({ browser, viewport });
    }
  }
  if (envs.length === 0) {
    envs.push({
      browser: 'chromium',
      viewport: { width: 375, height: 812 },
    });
  }
  return envs;
}

/**
 * Real browser-backed navigation and discovery auditor.
 * Replaces the T12 reachability stub by driving Playwright through @owerva/browser
 * and BFS discovery through @owerva/crawler.
 */
export function createNavigationAuditor(): Auditor {
  return {
    id: 'navigation',
    version: NAVIGATION_RULE_VERSION,

    plan(context): PlannedCheck[] {
      return configuredEnvironments(context).map((environment) => ({
        ruleId: NAVIGATION_RULE_ID,
        ruleVersion: NAVIGATION_RULE_VERSION,
        targetId: context.targetUrl,
        environment,
      }));
    },

    async run(context, signal) {
      const environments = configuredEnvironments(context);
      const primaryEnv = environments[0]!;
      const screenshotMode = context.config.evidence.screenshots;
      const captureAlways = screenshotMode === 'always';

      const results: TestResult[] = [];
      const findings: Finding[] = [];
      const coverage: CoverageEntry[] = [];
      const artifacts: Evidence[] = [];

      const cachedSnapshots = new Map<string, PageSnapshot>();
      const failedSeeds: Array<{
        url: string;
        outcome: 'not-tested' | 'scanner-error';
        reason: string;
      }> = [];

      let evidenceIdx = 0;

      const recordPageSnapshot = async (
        targetId: string,
        env: Environment,
        snapshot: PageSnapshot,
        planned: boolean,
      ) => {
        evidenceIdx += 1;
        const okStatus =
          snapshot.status !== null &&
          snapshot.status >= 200 &&
          snapshot.status < 400;
        const outcome = okStatus ? 'passed' : 'failed';
        const evidenceIds: string[] = [];

        const navEv = await context.recordEvidence({
          kind: 'network-log',
          mime: 'application/json',
          content: JSON.stringify({
            requestedUrl: snapshot.requestedUrl,
            finalUrl: snapshot.finalUrl,
            status: snapshot.status,
            title: snapshot.title,
            viewport: snapshot.viewport,
            environment: env,
            environmentMetadata: snapshot.environmentMetadata,
            pageErrorsCount: snapshot.pageErrors.length,
            pageErrors: snapshot.pageErrors.slice(0, 50),
            consoleErrorsCount: snapshot.consoleMessages.filter(
              (message) => message.type === 'error',
            ).length,
            consoleErrors: snapshot.consoleMessages
              .filter((message) => message.type === 'error')
              .slice(0, 50),
            requestsCount: snapshot.requests.length,
            responsesCount: snapshot.responses.length,
          }),
          hint: `navigation-${env.browser}-${env.viewport.width}x${env.viewport.height}-${evidenceIdx}`,
          source: 'navigation',
          sourceVersion: NAVIGATION_RULE_VERSION,
        });
        artifacts.push(navEv);
        evidenceIds.push(navEv.id);

        context.observations.pages.push({
          url: targetId,
          finalUrl: snapshot.finalUrl,
          environment: env,
          snapshot,
          evidenceIds: [navEv.id],
        });

        let screenshotBuf = snapshot.screenshot;
        if (!screenshotBuf && !okStatus && screenshotMode === 'on-failure') {
          const retryWithShot = await context.openPage(
            {
              url: snapshot.finalUrl,
              browser: env.browser,
              viewport: env.viewport,
              captureScreenshot: true,
            },
            signal,
          );
          if (retryWithShot.outcome === 'completed') {
            screenshotBuf = retryWithShot.snapshot.screenshot;
          }
        }

        if (screenshotBuf && screenshotMode !== 'never') {
          const shotEv = await context.recordEvidence({
            kind: 'screenshot',
            mime: 'image/png',
            content: screenshotBuf,
            hint: `screenshot-${evidenceIdx}-${env.viewport.width}x${env.viewport.height}`,
            source: 'navigation',
            sourceVersion: NAVIGATION_RULE_VERSION,
          });
          artifacts.push(shotEv);
          evidenceIds.push(shotEv.id);
        }

        const failureReason =
          snapshot.status === null
            ? 'Navigation completed without an HTTP status code'
            : `Unexpected HTTP status ${snapshot.status}`;

        results.push({
          ruleId: NAVIGATION_RULE_ID,
          ruleVersion: NAVIGATION_RULE_VERSION,
          targetId,
          outcome,
          evidenceIds,
          ...(okStatus ? {} : { reason: failureReason }),
        });

        coverage.push({
          targetId,
          ruleId: NAVIGATION_RULE_ID,
          environment: env,
          planned,
          outcome,
          ...(okStatus ? {} : { reason: failureReason }),
        });

        if (!okStatus) {
          findings.push({
            observationId: `obs-${context.runId}-nav-${evidenceIdx}`,
            ruleId: NAVIGATION_RULE_ID,
            ruleVersion: NAVIGATION_RULE_VERSION,
            targetId,
            location: { url: snapshot.finalUrl },
            environment: env,
            severity: 'high',
            confidence: 'high',
            verification: 'verified',
            lifecycle: 'open',
            evidenceIds,
            expected: 'HTTP 2xx/3xx response from approved target',
            actual: failureReason,
            remediation: 'Verify target route exists and returns HTTP 2xx/3xx',
          });
        }
      };

      const discovery = await discoverSite({
        seedUrl: context.targetUrl,
        policy: context.policy,
        budget: context.budget,
        maxDepth: context.config.scope.maxDepth,
        signal,
        fetchPage: async (url, pageSignal): Promise<CrawlPageOutcome> => {
          const opened = await context.openPage(
            {
              url,
              browser: primaryEnv.browser,
              viewport: primaryEnv.viewport,
              captureScreenshot: captureAlways,
            },
            pageSignal,
          );

          if (opened.outcome === 'completed') {
            cachedSnapshots.set(url, opened.snapshot);
            cachedSnapshots.set(opened.snapshot.finalUrl, opened.snapshot);
            return {
              kind: 'http',
              statusCode: opened.snapshot.status ?? 0,
              finalUrl: opened.snapshot.finalUrl,
              anchors: opened.snapshot.anchors,
            };
          }

          if (opened.outcome === 'not-tested') {
            failedSeeds.push({
              url,
              outcome: 'not-tested',
              reason: opened.reason,
            });
            return {
              kind: 'budget-skipped',
              reason: opened.reason,
            };
          }

          failedSeeds.push({
            url,
            outcome: 'scanner-error',
            reason: opened.reason,
          });
          return {
            kind: 'error',
            failureKind: 'browser-crash',
            reason: opened.reason,
          };
        },
      });

      context.observations.crawlLedger = discovery.ledger;

      const ledgerEv = await context.recordEvidence({
        kind: 'network-log',
        mime: 'application/json',
        content: JSON.stringify(discovery.ledger, null, 2),
        hint: 'crawl-ledger',
        source: 'crawler',
        sourceVersion: NAVIGATION_RULE_VERSION,
      });
      artifacts.push(ledgerEv);

      const pagesToAudit =
        discovery.visitedPages.length > 0
          ? discovery.visitedPages
          : [{ url: context.targetUrl, depth: 0 }];

      const primarySeedFailure =
        discovery.visitedPages.length === 0
          ? (failedSeeds[0] ?? {
              url: context.targetUrl,
              outcome: 'scanner-error' as const,
              reason: 'Navigation produced no visited pages',
            })
          : undefined;

      for (const pageRecord of pagesToAudit) {
        for (let envIdx = 0; envIdx < environments.length; envIdx += 1) {
          const env = environments[envIdx]!;
          const isPrimary = envIdx === 0;

          if (isPrimary && primarySeedFailure && pageRecord.url === context.targetUrl) {
            results.push({
              ruleId: NAVIGATION_RULE_ID,
              ruleVersion: NAVIGATION_RULE_VERSION,
              targetId: primarySeedFailure.url,
              outcome: primarySeedFailure.outcome,
              evidenceIds: [ledgerEv.id],
              reason: primarySeedFailure.reason,
            });
            coverage.push({
              targetId: primarySeedFailure.url,
              ruleId: NAVIGATION_RULE_ID,
              environment: env,
              planned: true,
              outcome: primarySeedFailure.outcome,
              reason: primarySeedFailure.reason,
            });
            continue;
          }

          if (isPrimary && cachedSnapshots.has(pageRecord.url)) {
            await recordPageSnapshot(
              pageRecord.url,
              env,
              cachedSnapshots.get(pageRecord.url)!,
              pageRecord.depth === 0,
            );
            continue;
          }

          if (signal.aborted || context.budget.cancelled) {
            const reason = 'Cancelled or budget exhausted before viewport navigation';
            results.push({
              ruleId: NAVIGATION_RULE_ID,
              ruleVersion: NAVIGATION_RULE_VERSION,
              targetId: pageRecord.url,
              outcome: 'not-tested',
              evidenceIds: [ledgerEv.id],
              reason,
            });
            coverage.push({
              targetId: pageRecord.url,
              ruleId: NAVIGATION_RULE_ID,
              environment: env,
              planned: pageRecord.depth === 0,
              outcome: 'not-tested',
              reason,
            });
            continue;
          }

          const opened = await context.openPage(
            {
              url: pageRecord.url,
              browser: env.browser,
              viewport: env.viewport,
              captureScreenshot: captureAlways,
            },
            signal,
          );

          if (opened.outcome === 'completed') {
            await recordPageSnapshot(
              pageRecord.url,
              env,
              opened.snapshot,
              pageRecord.depth === 0,
            );
          } else {
            results.push({
              ruleId: NAVIGATION_RULE_ID,
              ruleVersion: NAVIGATION_RULE_VERSION,
              targetId: pageRecord.url,
              outcome: opened.outcome,
              evidenceIds: [ledgerEv.id],
              reason: opened.reason,
            });
            coverage.push({
              targetId: pageRecord.url,
              ruleId: NAVIGATION_RULE_ID,
              environment: env,
              planned: pageRecord.depth === 0,
              outcome: opened.outcome,
              reason: opened.reason,
            });
          }
        }
      }

      return {
        runId: context.runId,
        results,
        findings,
        coverage,
        artifacts,
      };
    },
  };
}
