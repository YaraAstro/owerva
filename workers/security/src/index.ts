import {
  runTestsslAudit,
  runZapAudit,
  type RestrictedProcessRunner,
  type TestsslRuntimeKind,
  type ZapRuntimeKind,
} from "@owerva/adapter-zap";
import {
  runWorkerProcess,
  type RunWorkerProcessOptions,
  type WorkerHandler,
} from "@owerva/core";
import type { ActiveSecretLease } from "@owerva/evidence";
import {
  AuditResult,
  type ApprovalRecord,
  type CoverageEntry,
  type Evidence,
  type Finding,
  type TestResult,
  type WorkerResultEnvelope,
} from "@owerva/schema";
import {
  constrainedFetch,
  type DnsResolver,
  type PinnedTransport,
} from "@owerva/scope";

export interface SecurityWorkerOptions {
  readonly resolver?: DnsResolver;
  readonly transport?: PinnedTransport;
  readonly enableZap?: boolean;
  readonly zapRuntime?: ZapRuntimeKind;
  readonly zapExecutableOverride?: string;
  readonly zapProcessRunner?: RestrictedProcessRunner;
  readonly enableTestssl?: boolean;
  readonly testsslRuntime?: TestsslRuntimeKind;
  readonly testsslProxyHostPort?: string;
  readonly testsslExecutableOverride?: string;
  readonly testsslProcessRunner?: RestrictedProcessRunner;
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
  readonly activeSecretLeases?: readonly ActiveSecretLease[];
}

export function createSecurityWorkerHandler(
  workerOptions: SecurityWorkerOptions = {},
): WorkerHandler {
  return {
    workerType: "security",
    version: "0.2.0",

    async execute(ctx) {
      const targetUrl = ctx.job.config.target.baseUrl;
      const targetOrigin = new URL(targetUrl).origin;
      const browser = ctx.job.config.browsers[0] ?? "chromium";
      const viewport = ctx.job.config.viewports[0] ?? {
        width: 375,
        height: 812,
      };
      const environment = { browser, viewport };

      // Active/intrusive mode remains disabled unless containment + reviewer sign-off are explicitly active
      if (
        ctx.job.requestedMode === "active-scan" &&
        ctx.job.deeperScanningEnabled !== true
      ) {
        const reason =
          "Active scanning is disabled until containment and independent reviewer approval are verified";
        return AuditResult.parse({
          runId: ctx.job.runId,
          results: [
            {
              ruleId: "worker.security.passive-headers",
              ruleVersion: "1.0.0",
              targetId: targetUrl,
              outcome: "not-tested",
              evidenceIds: [],
              reason,
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: targetUrl,
              ruleId: "worker.security.passive-headers",
              environment,
              planned: false,
              outcome: "not-tested",
              reason,
            },
          ],
          artifacts: [],
        });
      }

      if (workerOptions.enableZap || workerOptions.enableTestssl) {
        const results: TestResult[] = [];
        const findings: Finding[] = [];
        const coverage: CoverageEntry[] = [];
        const artifacts: Evidence[] = [];

        const recordWorkerEvidence = async (input: {
          readonly kind: "network-log" | "metrics";
          readonly mime: string;
          readonly content: string;
          readonly source: string;
          readonly sourceVersion: string;
          readonly hint?: string;
        }): Promise<{ id: string }> => {
          const ev = await ctx.evidenceStore.put(input);
          artifacts.push(ev);
          return { id: ev.id };
        };

        if (workerOptions.enableZap) {
          const zapOut = await runZapAudit({
            runId: ctx.job.runId,
            jobId: `${ctx.job.jobId}-zap`,
            config: ctx.job.config,
            approval: ctx.job.approvalSnapshot,
            requestedMode: ctx.job.requestedMode,
            ...(ctx.job.requestedTestAccountRef !== undefined
              ? { requestedTestAccountRef: ctx.job.requestedTestAccountRef }
              : {}),
            ...(ctx.job.deeperScanningEnabled !== undefined
              ? { deeperScanningEnabled: ctx.job.deeperScanningEnabled }
              : {}),
            ...(ctx.job.requiresExternalEgress !== undefined
              ? { requiresExternalEgress: ctx.job.requiresExternalEgress }
              : {}),
            policy: ctx.policy,
            budget: ctx.budget,
            environment,
            ceilings: ctx.job.ceilings,
            ...(workerOptions.zapRuntime
              ? { runtime: workerOptions.zapRuntime }
              : {}),
            ...(workerOptions.zapExecutableOverride
              ? { executableOverride: workerOptions.zapExecutableOverride }
              : {}),
            scratchRoot: ctx.scratchDir,
            ...(workerOptions.resolver
              ? { resolver: workerOptions.resolver }
              : {}),
            ...(workerOptions.zapProcessRunner
              ? { processRunner: workerOptions.zapProcessRunner }
              : {}),
            ...(workerOptions.lookupLiveApproval
              ? { lookupLiveApproval: workerOptions.lookupLiveApproval }
              : {}),
            ...(workerOptions.activeSecretLeases
              ? { activeSecretLeases: workerOptions.activeSecretLeases }
              : {}),
            signal: ctx.signal,
            recordEvidence: recordWorkerEvidence,
          });

          if (zapOut.outcome === "completed") {
            results.push(...zapOut.normalized.results);
            findings.push(...zapOut.normalized.findings);
            coverage.push(...zapOut.normalized.coverage);
          } else {
            results.push({
              ruleId: "OWERVA-ZAP-PASSIVE-OBSERVATION",
              ruleVersion: "1.0.0",
              targetId: targetUrl,
              outcome: zapOut.outcome,
              evidenceIds: [],
              reason: zapOut.reason,
            });
            coverage.push({
              targetId: targetUrl,
              ruleId: "OWERVA-ZAP-PASSIVE-OBSERVATION",
              environment,
              planned: !zapOut.denied,
              outcome: zapOut.outcome,
              reason: zapOut.reason,
            });
          }
        }

        if (workerOptions.enableTestssl) {
          const tlsOut = await runTestsslAudit({
            runId: ctx.job.runId,
            jobId: `${ctx.job.jobId}-tls`,
            config: ctx.job.config,
            approval: ctx.job.approvalSnapshot,
            ...(ctx.job.deeperScanningEnabled !== undefined
              ? { deeperScanningEnabled: ctx.job.deeperScanningEnabled }
              : {}),
            ...(ctx.job.requiresExternalEgress !== undefined
              ? { requiresExternalEgress: ctx.job.requiresExternalEgress }
              : {}),
            policy: ctx.policy,
            budget: ctx.budget,
            environment,
            ceilings: ctx.job.ceilings,
            ...(workerOptions.testsslRuntime
              ? { runtime: workerOptions.testsslRuntime }
              : {}),
            ...(workerOptions.testsslProxyHostPort
              ? { proxyHostPort: workerOptions.testsslProxyHostPort }
              : {}),
            ...(workerOptions.testsslExecutableOverride
              ? { executableOverride: workerOptions.testsslExecutableOverride }
              : {}),
            scratchRoot: ctx.scratchDir,
            ...(workerOptions.resolver
              ? { resolver: workerOptions.resolver }
              : {}),
            ...(workerOptions.testsslProcessRunner
              ? { processRunner: workerOptions.testsslProcessRunner }
              : {}),
            ...(workerOptions.lookupLiveApproval
              ? { lookupLiveApproval: workerOptions.lookupLiveApproval }
              : {}),
            ...(workerOptions.activeSecretLeases
              ? { activeSecretLeases: workerOptions.activeSecretLeases }
              : {}),
            signal: ctx.signal,
            recordEvidence: recordWorkerEvidence,
          });

          if (tlsOut.outcome === "completed") {
            results.push(...tlsOut.normalized.results);
            findings.push(...tlsOut.normalized.findings);
            coverage.push(...tlsOut.normalized.coverage);
          } else {
            results.push({
              ruleId: "OWERVA-TLS-DIAGNOSTICS",
              ruleVersion: "1.0.0",
              targetId: targetUrl,
              outcome: tlsOut.outcome,
              evidenceIds: [],
              reason: tlsOut.reason,
            });
            coverage.push({
              targetId: targetUrl,
              ruleId: "OWERVA-TLS-DIAGNOSTICS",
              environment,
              planned: tlsOut.code !== "INAPPLICABLE_NON_HTTPS",
              outcome: tlsOut.outcome,
              reason: tlsOut.reason,
            });
          }
        }

        return AuditResult.parse({
          runId: ctx.job.runId,
          results,
          findings,
          coverage,
          artifacts,
        });
      }

      const authHeaders = ctx.secretInjector
        ? await ctx.secretInjector.getHeadersForOrigin(targetOrigin)
        : {};

      const fetchOutcome = await constrainedFetch(targetUrl, {
        policy: ctx.policy,
        budget: ctx.budget,
        method: "GET",
        headers: authHeaders,
        ...(workerOptions.resolver ? { resolver: workerOptions.resolver } : {}),
        ...(workerOptions.transport
          ? { transport: workerOptions.transport }
          : {}),
      });

      if (fetchOutcome.outcome !== "completed") {
        return AuditResult.parse({
          runId: ctx.job.runId,
          results: [
            {
              ruleId: "worker.security.passive-headers",
              ruleVersion: "1.0.0",
              targetId: targetUrl,
              outcome: fetchOutcome.outcome,
              evidenceIds: [],
              reason: fetchOutcome.reason,
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: targetUrl,
              ruleId: "worker.security.passive-headers",
              environment,
              planned: true,
              outcome: fetchOutcome.outcome,
              reason: fetchOutcome.reason,
            },
          ],
          artifacts: [],
        });
      }

      const ev = await ctx.evidenceStore.put({
        kind: "network-log",
        mime: "application/json",
        content: JSON.stringify({
          finalUrl: fetchOutcome.finalUrl,
          status: fetchOutcome.status,
          headers: fetchOutcome.headers,
        }),
        source: "worker-security",
        sourceVersion: "0.1.0",
        hint: "security-passive",
      });

      return AuditResult.parse({
        runId: ctx.job.runId,
        results: [
          {
            ruleId: "worker.security.passive-headers",
            ruleVersion: "1.0.0",
            targetId: targetUrl,
            outcome: "passed",
            evidenceIds: [ev.id],
          },
        ],
        findings: [],
        coverage: [
          {
            targetId: targetUrl,
            ruleId: "worker.security.passive-headers",
            environment,
            planned: true,
            outcome: "passed",
          },
        ],
        artifacts: [ev],
      });
    },
  };
}

export async function runSecurityWorkerJob(
  options: RunWorkerProcessOptions,
  workerOptions: SecurityWorkerOptions = {},
): Promise<WorkerResultEnvelope> {
  return runWorkerProcess(createSecurityWorkerHandler(workerOptions), options);
}
