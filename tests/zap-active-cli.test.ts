import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runContainedActiveZapScan, summarizeActiveProxyState } from "../apps/cli/dist/zap-active.js";

describe("T31 active CLI approval gate", () => {
  it("does not treat unavailable proxy logs or a failed topology check as full coverage", () => {
    expect(summarizeActiveProxyState({ code: 1, stdout: "", stderr: "Podman error" }, true))
      .toMatchObject({ proxyDenials: null, proxyDenialReasons: null,
        incompleteReason: expect.stringMatching(/unavailable/) });
    expect(summarizeActiveProxyState({ code: 0, stdout: "", stderr: "" }, false))
      .toMatchObject({ proxyDenials: 0, incompleteReason: expect.stringMatching(/not healthy/) });
    expect(summarizeActiveProxyState({ code: 0,
      stdout: "owerva-active-proxy-denied:method\n", stderr: "" }, true))
      .toMatchObject({ proxyDenials: 1, proxyDenialReasons: { method: 1 },
        incompleteReason: expect.stringMatching(/denied/) });
    expect(summarizeActiveProxyState({ code: 0, stdout: "", stderr: "" }, true))
      .toEqual({ proxyDenials: 0, proxyDenialReasons: {}, incompleteReason: null });
  });
  it("rejects a passive-only approval before creating any Podman resources", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "owerva-active-cli-"));
    try {
      const config = { version: 1, profile: "standard",
        target: { baseUrl: "https://staging.example.com/good" },
        scope: { mode: "staging", allowedOrigins: ["https://staging.example.com"],
          maxPages: 1, maxDepth: 0, maxRequests: 10,
          maxBytes: 100000, maxDurationMs: 30000 },
        auditors: ["security"], browsers: ["chromium"],
        viewports: [{ width: 375, height: 812 }],
        evidence: { screenshots: "never" } };
      const now = Date.now();
      const approval = { approvalId: "passive-only", project: "fixture", operator: "test",
        permissionReference: "PASSIVE-ONLY", permissionBasis: "written-authorization",
        domainOwnershipOnly: false, environment: "staging",
        allowedOrigins: ["https://staging.example.com"], allowedModes: ["passive"],
        allowedMethods: ["GET"],
        limits: { maxRequestsPerSecond: 10, maxRequests: 10,
          maxDurationMs: 30000, maxPages: 1, maxBytes: 100000 },
        permittedTestAccountRefs: [], issuedAt: new Date(now - 1000).toISOString(),
        expiresAt: new Date(now + 60000).toISOString(), revoked: false,
        reviewer: { reviewerId: "test-reviewer", status: "approved",
          reviewedAt: new Date(now - 1000).toISOString(),
          writtenApprovalRef: "PASSIVE-ONLY", approvedModes: ["passive"],
          approvedEgress: true } };
      const configFile = path.join(dir, "config.json");
      const approvalFile = path.join(dir, "approval.json");
      await Promise.all([writeFile(configFile, JSON.stringify(config)),
        writeFile(approvalFile, JSON.stringify(approval))]);
      await expect(runContainedActiveZapScan(configFile, approvalFile))
        .rejects.toThrow(/separately approved/);
    } finally {
      if (path.resolve(dir).startsWith(`${path.resolve(os.tmpdir())}${path.sep}`))
        await rm(dir, { recursive: true, force: true });
    }
  });
});
