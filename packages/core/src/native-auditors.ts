import {
  DISC_RULE_VERSION,
  RULE_BROKEN_LINKS,
  RULE_TITLE,
  evaluateBrokenLinks,
  evaluateDocumentTitle,
} from '@owerva/auditor-discoverability';
import {
  OVERFLOW_RULE_ID,
  OVERFLOW_RULE_VERSION,
  evaluateHorizontalOverflow,
} from '@owerva/auditor-responsive';
import {
  RULE_COOKIES,
  RULE_CSP,
  RULE_FRAMING,
  RULE_HTTPS_HSTS,
  RULE_MIXED_CONTENT,
  RULE_REFERRER,
  RULE_XCTO,
  SEC_RULE_VERSION,
  evaluateSecurityHeaders,
  evaluateTransportSecurity,
} from '@owerva/auditor-security';
import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';
import type { Auditor, AuditorContext, PlannedCheck } from './auditor.js';

function defaultEnvironments(context: AuditorContext): Environment[] {
  const envs: Environment[] = [];
  for (const browser of context.config.browsers) {
    for (const viewport of context.config.viewports) {
      envs.push({ browser, viewport });
    }
  }
  return envs.length > 0
    ? envs
    : [{ browser: 'chromium', viewport: { width: 375, height: 812 } }];
}

export function createResponsiveAuditor(): Auditor {
  return {
    id: 'responsive',
    version: OVERFLOW_RULE_VERSION,

    plan(context): PlannedCheck[] {
      return defaultEnvironments(context).map((environment) => ({
        ruleId: OVERFLOW_RULE_ID,
        ruleVersion: OVERFLOW_RULE_VERSION,
        targetId: context.targetUrl,
        environment,
      }));
    },

    async run(context, signal) {
      const results: TestResult[] = [];
      const findings: Finding[] = [];
      const coverage: CoverageEntry[] = [];
      const artifacts: Evidence[] = [];

      const observed = context.observations.pages;
      if (observed.length === 0) {
        const env = defaultEnvironments(context)[0]!;
        const reason = 'No page observations available for responsive evaluation';
        return {
          runId: context.runId,
          results: [
            {
              ruleId: OVERFLOW_RULE_ID,
              ruleVersion: OVERFLOW_RULE_VERSION,
              targetId: context.targetUrl,
              outcome: 'not-tested',
              evidenceIds: [],
              reason,
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: context.targetUrl,
              ruleId: OVERFLOW_RULE_ID,
              environment: env,
              planned: true,
              outcome: 'not-tested',
              reason,
            },
          ],
          artifacts: [],
        };
      }

      for (const page of observed) {
        if (signal.aborted) break;
        const evalOut = await evaluateHorizontalOverflow({
          runId: context.runId,
          targetId: page.url,
          environment: page.environment,
          snapshot: page.snapshot,
          screenshotMode: context.config.evidence.screenshots,
          planned: page.url === context.targetUrl,
          recordEvidence: (evInput) => context.recordEvidence(evInput),
          captureScreenshot: async () => {
            const shotPage = await context.openPage(
              {
                url: page.finalUrl,
                viewport: page.environment.viewport,
                captureScreenshot: true,
              },
              signal,
            );
            return shotPage.outcome === 'completed'
              ? shotPage.snapshot.screenshot
              : undefined;
          },
        });
        results.push(evalOut.result);
        coverage.push(evalOut.coverage);
        findings.push(...evalOut.findings);
        artifacts.push(...evalOut.artifacts);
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

export function createSecurityAuditor(): Auditor {
  const securityRules = [
    RULE_CSP,
    RULE_FRAMING,
    RULE_XCTO,
    RULE_REFERRER,
    RULE_COOKIES,
    RULE_HTTPS_HSTS,
    RULE_MIXED_CONTENT,
  ];

  return {
    id: 'security',
    version: SEC_RULE_VERSION,

    plan(context): PlannedCheck[] {
      const env = defaultEnvironments(context)[0]!;
      return securityRules.map((ruleId) => ({
        ruleId,
        ruleVersion: SEC_RULE_VERSION,
        targetId: context.targetUrl,
        environment: env,
      }));
    },

    async run(context) {
      const env = defaultEnvironments(context)[0]!;
      const primaryPage = context.observations.pages[0];

      if (!primaryPage) {
        const reason = 'No observed HTTP response metadata for security evaluation';
        return {
          runId: context.runId,
          results: securityRules.map((ruleId) => ({
            ruleId,
            ruleVersion: SEC_RULE_VERSION,
            targetId: context.targetUrl,
            outcome: 'not-tested' as const,
            evidenceIds: [],
            reason,
          })),
          findings: [],
          coverage: securityRules.map((ruleId) => ({
            targetId: context.targetUrl,
            ruleId,
            environment: env,
            planned: true,
            outcome: 'not-tested' as const,
            reason,
          })),
          artifacts: [],
        };
      }

      const headerSnapshotEv = await context.recordEvidence({
        kind: 'network-log',
        mime: 'application/json',
        content: JSON.stringify({
          url: primaryPage.finalUrl,
          status: primaryPage.snapshot.status,
          headers: primaryPage.snapshot.documentHeaders,
        }),
        hint: 'security-headers',
        source: 'security-auditor',
        sourceVersion: SEC_RULE_VERSION,
      });

      const evidenceIds = [...primaryPage.evidenceIds, headerSnapshotEv.id];
      const headersOut = evaluateSecurityHeaders({
        runId: context.runId,
        targetId: primaryPage.url,
        url: primaryPage.finalUrl,
        status: primaryPage.snapshot.status,
        headers: primaryPage.snapshot.documentHeaders,
        environment: primaryPage.environment,
        evidenceIds,
        planned: true,
      });

      const transportOut = evaluateTransportSecurity({
        runId: context.runId,
        targetId: primaryPage.url,
        url: primaryPage.finalUrl,
        mode: context.config.scope.mode,
        headers: primaryPage.snapshot.documentHeaders,
        subresourceUrls: primaryPage.snapshot.requests.map((r) => r.url),
        environment: primaryPage.environment,
        evidenceIds,
        planned: true,
      });

      return {
        runId: context.runId,
        results: [...headersOut.results, ...transportOut.results],
        findings: [...headersOut.findings, ...transportOut.findings],
        coverage: [...headersOut.coverage, ...transportOut.coverage],
        artifacts: [headerSnapshotEv],
      };
    },
  };
}

export function createDiscoverabilityAuditor(): Auditor {
  return {
    id: 'discoverability',
    version: DISC_RULE_VERSION,

    plan(context): PlannedCheck[] {
      const env = defaultEnvironments(context)[0]!;
      return [
        {
          ruleId: RULE_TITLE,
          ruleVersion: DISC_RULE_VERSION,
          targetId: context.targetUrl,
          environment: env,
        },
        {
          ruleId: RULE_BROKEN_LINKS,
          ruleVersion: DISC_RULE_VERSION,
          targetId: context.targetUrl,
          environment: env,
        },
      ];
    },

    async run(context) {
      const env = defaultEnvironments(context)[0]!;
      const primaryPage = context.observations.pages[0];

      if (!primaryPage) {
        const reason = 'No observed page snapshot for discoverability evaluation';
        return {
          runId: context.runId,
          results: [RULE_TITLE, RULE_BROKEN_LINKS].map((ruleId) => ({
            ruleId,
            ruleVersion: DISC_RULE_VERSION,
            targetId: context.targetUrl,
            outcome: 'not-tested' as const,
            evidenceIds: [],
            reason,
          })),
          findings: [],
          coverage: [RULE_TITLE, RULE_BROKEN_LINKS].map((ruleId) => ({
            targetId: context.targetUrl,
            ruleId,
            environment: env,
            planned: true,
            outcome: 'not-tested' as const,
            reason,
          })),
          artifacts: [],
        };
      }

      const titleOut = evaluateDocumentTitle({
        runId: context.runId,
        targetId: primaryPage.url,
        url: primaryPage.finalUrl,
        title: primaryPage.snapshot.title,
        environment: primaryPage.environment,
        evidenceIds: primaryPage.evidenceIds,
        planned: true,
      });

      const ledgerEntries = context.observations.crawlLedger?.entries ?? [];
      const linksOut = evaluateBrokenLinks({
        runId: context.runId,
        targetId: primaryPage.url,
        entries: ledgerEntries,
        environment: primaryPage.environment,
        evidenceIds: primaryPage.evidenceIds,
        planned: true,
      });

      return {
        runId: context.runId,
        results: [...titleOut.results, ...linksOut.results],
        findings: [...titleOut.findings, ...linksOut.findings],
        coverage: [...titleOut.coverage, ...linksOut.coverage],
        artifacts: [],
      };
    },
  };
}
