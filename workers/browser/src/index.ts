import { openApprovedPage, type BrowserLauncher } from "@owerva/browser";
import {
  assertNoStorageStateExport,
  runWorkerProcess,
  type RunWorkerProcessOptions,
  type WorkerHandler,
} from "@owerva/core";
import { AuditResult, type WorkerResultEnvelope } from "@owerva/schema";
import type { DnsResolver } from "@owerva/scope";

export interface BrowserWorkerOptions {
  readonly chromiumSandbox?: boolean;
  readonly resolver?: DnsResolver;
  readonly browserLauncher?: BrowserLauncher;
  readonly storageStatePath?: unknown;
  readonly exportStorageState?: unknown;
}

export function createBrowserWorkerHandler(
  workerOptions: BrowserWorkerOptions = {},
): WorkerHandler {
  assertNoStorageStateExport(workerOptions);

  return {
    workerType: "browser",
    version: "0.1.0",

    async execute(ctx) {
      const browser = ctx.job.config.browsers[0] ?? "chromium";
      const viewport = ctx.job.config.viewports[0] ?? {
        width: 375,
        height: 812,
      };
      const isAuthenticated = ctx.job.requestedTestAccountRef !== undefined;
      const allowCapture =
        ctx.job.allowAuthenticatedCapture === true || !isAuthenticated;
      const captureScreenshot =
        allowCapture && ctx.job.config.evidence.screenshots === "always";

      const pageOutcome = await openApprovedPage(
        {
          url: ctx.job.config.target.baseUrl,
          browser,
          viewport,
          captureScreenshot,
        },
        {
          policy: ctx.policy,
          budget: ctx.budget,
          chromiumSandbox: workerOptions.chromiumSandbox ?? true,
          ...(workerOptions.resolver
            ? { resolver: workerOptions.resolver }
            : {}),
          ...(workerOptions.browserLauncher
            ? { browserLauncher: workerOptions.browserLauncher }
            : {}),
        },
        ctx.signal,
      );

      if (pageOutcome.outcome !== "completed") {
        return AuditResult.parse({
          runId: ctx.job.runId,
          results: [
            {
              ruleId: "worker.browser.navigation",
              ruleVersion: "1.0.0",
              targetId: ctx.job.config.target.baseUrl,
              outcome: pageOutcome.outcome,
              evidenceIds: [],
              reason: pageOutcome.reason,
            },
          ],
          findings: [],
          coverage: [
            {
              targetId: ctx.job.config.target.baseUrl,
              ruleId: "worker.browser.navigation",
              environment: { browser, viewport },
              planned: true,
              outcome: pageOutcome.outcome,
              reason: pageOutcome.reason,
            },
          ],
          artifacts: [],
        });
      }

      const artifacts = [];
      const logEvidence = await ctx.evidenceStore.put({
        kind: "network-log",
        mime: "application/json",
        content: JSON.stringify({
          finalUrl: pageOutcome.snapshot.finalUrl,
          status: pageOutcome.snapshot.status,
          requests: pageOutcome.snapshot.requests,
        }),
        source: "worker-browser",
        sourceVersion: "0.1.0",
        hint: "browser-network",
      });
      artifacts.push(logEvidence);

      if (pageOutcome.snapshot.screenshot && allowCapture) {
        const shotEvidence = await ctx.evidenceStore.put({
          kind: "screenshot",
          mime: "image/png",
          content: pageOutcome.snapshot.screenshot,
          source: "worker-browser",
          sourceVersion: "0.1.0",
          hint: "browser-page",
        });
        artifacts.push(shotEvidence);
      }

      return AuditResult.parse({
        runId: ctx.job.runId,
        results: [
          {
            ruleId: "worker.browser.navigation",
            ruleVersion: "1.0.0",
            targetId: ctx.job.config.target.baseUrl,
            outcome: "passed",
            evidenceIds: artifacts.map((a) => a.id),
          },
        ],
        findings: [],
        coverage: [
          {
            targetId: ctx.job.config.target.baseUrl,
            ruleId: "worker.browser.navigation",
            environment: { browser, viewport },
            planned: true,
            outcome: "passed",
          },
        ],
        artifacts,
      });
    },
  };
}

export async function runBrowserWorkerJob(
  options: RunWorkerProcessOptions,
  workerOptions: BrowserWorkerOptions = {},
): Promise<WorkerResultEnvelope> {
  return runWorkerProcess(createBrowserWorkerHandler(workerOptions), options);
}
