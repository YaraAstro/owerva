import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runContainedActiveZapScan, summarizeActiveProxyState } from "../apps/cli/dist/zap-active.js";
import { brokerDnsArgs } from "../apps/cli/dist/live.js";

describe("T31 active CLI approval gate", () => {
  it("allows only a public IPv4 resolver override for contained brokers", () => {
    expect(brokerDnsArgs("1.1.1.1")).toEqual(["--dns", "1.1.1.1"]);
    for (const address of ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "dns.example.com"])
      expect(() => brokerDnsArgs(address)).toThrow(/public IPv4/);
  });
  it("rejects a route set that differs from the active approval before Podman", async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), "owerva-active-paths-"));
    try {
      const origin = "https://staging.example.com";
      const now = Date.now();
      const config = { version: 1, profile: "standard",
        target: { baseUrl: `${origin}/`, routes: ["/collection", "/contact"] },
        scope: { mode: "staging", allowedOrigins: [origin],
          allowedPaths: ["/", "/collection", "/contact"],
          maxPages: 3, maxDepth: 0, maxRequests: 100,
          maxBytes: 2_000_000, maxDurationMs: 180_000 } };
      const approval = { approvalId: "active-path-mismatch", project: "fixture",
        operator: "test", permissionReference: "ACTIVE-PATH-MISMATCH",
        permissionBasis: "written-authorization", domainOwnershipOnly: false,
        environment: "staging", allowedOrigins: [origin],
        allowedPaths: ["/", "/collection"], allowedModes: ["active-scan"],
        allowedMethods: ["GET", "POST"],
        limits: { maxRequestsPerSecond: 5, maxRequests: 100,
          maxDurationMs: 180_000, maxPages: 3, maxBytes: 2_000_000 },
        permittedTestAccountRefs: [],
        issuedAt: new Date(now - 1_000).toISOString(),
        expiresAt: new Date(now + 60_000).toISOString(), revoked: false,
        reviewer: { reviewerId: "fixture-reviewer", status: "approved",
          reviewedAt: new Date(now - 1_000).toISOString(),
          writtenApprovalRef: "ACTIVE-PATH-MISMATCH",
          approvedModes: ["active-scan"], approvedEgress: true } };
      const configFile = path.join(dir, "config.json");
      const approvalFile = path.join(dir, "approval.json");
      await Promise.all([writeFile(configFile, JSON.stringify(config)),
        writeFile(approvalFile, JSON.stringify(approval))]);
      await expect(runContainedActiveZapScan(configFile, approvalFile))
        .rejects.toThrow(/separately approved exact HTTPS staging paths/);
    } finally {
      if (path.resolve(dir).startsWith(`${path.resolve(os.tmpdir())}${path.sep}`))
        await rm(dir, { recursive: true, force: true });
    }
  });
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
