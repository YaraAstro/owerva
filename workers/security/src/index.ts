import {
  runWorkerProcess,
  type RunWorkerProcessOptions,
  type WorkerHandler,
} from "@owerva/core";
import { AuditResult, type WorkerResultEnvelope } from "@owerva/schema";
import {
  constrainedFetch,
  type DnsResolver,
  type PinnedTransport,
} from "@owerva/scope";

export interface SecurityWorkerOptions {
  readonly resolver?: DnsResolver;
  readonly transport?: PinnedTransport;
}

export function createSecurityWorkerHandler(
  workerOptions: SecurityWorkerOptions = {},
): WorkerHandler {
  return {
    workerType: "security",
    version: "0.1.0",

    async execute(ctx) {
      const targetUrl = ctx.job.config.target.baseUrl;
      const targetOrigin = new URL(targetUrl).origin;
      const browser = ctx.job.config.browsers[0] ?? "chromium";
      const viewport = ctx.job.config.viewports[0] ?? {
        width: 375,
        height: 812,
      };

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
              environment: { browser, viewport },
              planned: false,
              outcome: "not-tested",
              reason,
            },
          ],
          artifacts: [],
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
              environment: { browser, viewport },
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
            environment: { browser, viewport },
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
