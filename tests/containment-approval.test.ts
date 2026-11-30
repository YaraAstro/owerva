import { existsSync } from "node:fs";
import {
  mkdir,
  mkdtemp,
  rm,
  symlink,
  utimes,
  writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfigFromString } from "../packages/config/dist/index.js";
import {
  InMemoryLabSecretProvider,
  WorkerBroker,
  WorkerSecretBroker,
  assertNoPayloadSecrets,
  assertNoSecretCliArgs,
  assertNoStorageStateExport,
  buildWorkerContainerSpec,
  runAudit,
  runWorkerProcess,
  type WorkerHandler,
} from "../packages/core/dist/index.js";
import {
  EvidenceStore,
  SecretLeakQuarantinedError,
  deleteRunArtifacts,
  purgeExpiredArtifacts,
  readEvidence,
} from "../packages/evidence/dist/index.js";
import {
  ApprovalRecord,
  AuditResult,
  type WorkerHeartbeat,
} from "../packages/schema/dist/index.js";
import {
  ApprovalRegistry,
  createApprovalSnapshot,
  evaluateApproval,
  isPublicProfileNonIntrusive,
} from "../packages/scope/dist/index.js";
import { runBrowserWorkerJob } from "../workers/browser/dist/index.js";
import { runSecurityWorkerJob } from "../workers/security/dist/index.js";
import { runSourceWorkerJob } from "../workers/source/dist/index.js";
import {
  startFixtureServer,
  startSinkServer,
} from "../fixtures/web/server.mjs";

const tempDirs: string[] = [];
const serverCleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(serverCleanups.splice(0).map((fn) => fn()));
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

async function makeTempDir(prefix = "owerva-t30-"): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeApproval(overrides: Record<string, unknown> = {}): ApprovalRecord {
  const now = Date.now();
  return ApprovalRecord.parse({
    approvalId: "apr-lab-001",
    project: "owevra-lab",
    operator: "operator-1",
    permissionReference: "AUTHZ-LAB-2026-001",
    permissionBasis: "lab-fixture-policy",
    domainOwnershipOnly: false,
    environment: "fixture",
    allowedOrigins: ["http://127.0.0.1:4173"],
    allowedPaths: ["/good", "/redirect-sink"],
    allowedModes: ["passive", "authenticated-read", "source-scan"],
    allowedMethods: ["GET", "HEAD"],
    limits: {
      maxRequestsPerSecond: 10,
      maxRequests: 100,
      maxDurationMs: 30_000,
      maxPages: 10,
      maxBytes: 5_000_000,
    },
    permittedTestAccountRefs: [
      {
        accountRef: "lab-user-1",
        role: "customer",
        credentialRef: "lab/users/customer-1",
        maxTtlSeconds: 300,
        allowedOrigins: ["http://127.0.0.1:4173"],
      },
    ],
    issuedAt: new Date(now - 60_000).toISOString(),
    expiresAt: new Date(now + 3_600_000).toISOString(),
    revoked: false,
    reviewer: {
      reviewerId: "sec-reviewer-1",
      status: "approved",
      reviewedAt: new Date(now - 30_000).toISOString(),
      writtenApprovalRef: "REVIEW-SIGN-001",
      approvedModes: ["passive", "authenticated-read", "source-scan"],
      approvedEgress: false,
    },
    ...overrides,
  });
}

function makeFixtureAuditConfig(
  origin: string,
  extra: Record<string, unknown> = {},
) {
  return loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: "quick",
      target: { baseUrl: `${origin}/good` },
      scope: {
        mode: "fixture",
        allowedOrigins: [origin],
      },
      ...extra,
    }),
    { format: "json" },
  ).config;
}

describe("T30 Step 1 & 4: approval records, snapshots, and secret boundaries", () => {
  it("allows a bounded v1 owner decision for staging without misrepresenting reviewer sign-off", () => {
    const now = Date.now();
    const staging = makeApproval({
      environment: "staging",
      permissionBasis: "written-authorization",
      allowedOrigins: ["https://staging.example.com"],
      allowedModes: ["passive", "active-scan"],
      reviewer: {
        reviewerId: "pending-independent-review",
        status: "pending",
        approvedModes: [],
        approvedEgress: false,
      },
      temporaryOwnerApproval: {
        ownerId: "project-owner",
        writtenApprovalRef: "V1-STAGING-DECISION-001",
        approvedAt: new Date(now - 60_000).toISOString(),
        expiresAt: new Date(now + 600_000).toISOString(),
        approvedModes: ["passive", "active-scan"],
        approvedEgress: true,
        reason: "Verify v1 behavior against owner-controlled staging",
      },
    });
    const request = {
      approval: staging,
      targetUrl: "https://staging.example.com/good",
      environment: "staging" as const,
      requestedMode: "passive" as const,
    };
    expect(evaluateApproval(request).allowed).toBe(true);
    expect(
      evaluateApproval({
        ...request,
        requestedMode: "active-scan",
        deeperScanningEnabled: true,
      }).allowed,
    ).toBe(true);
    expect(
      evaluateApproval({ ...request, requestedMode: "active-scan" }),
    ).toMatchObject({ allowed: false, code: "DEEPER_SCANNING_DISABLED" });
    expect(
      evaluateApproval({ ...request, now: new Date(now + 601_000) }),
    ).toMatchObject({ allowed: false, code: "REVIEWER_APPROVAL_REQUIRED" });
    expect(
      evaluateApproval({
        ...request,
        approval: {
          ...staging,
          temporaryOwnerApproval: {
            ...staging.temporaryOwnerApproval!,
            approvedEgress: false,
          },
        },
      }),
    ).toMatchObject({ allowed: false, code: "EGRESS_APPROVAL_REQUIRED" });
    expect(
      evaluateApproval({
        ...request,
        approval: {
          ...staging,
          reviewer: { ...staging.reviewer, status: "rejected" },
        },
      }),
    ).toMatchObject({ allowed: false, code: "REVIEWER_APPROVAL_REQUIRED" });
    expect(() =>
      ApprovalRecord.parse({ ...staging, environment: "production" }),
    ).toThrow();
    const boundaryRecord = {
      ...staging,
      expiresAt: new Date(now + 61 * 24 * 60 * 60 * 1000).toISOString(),
      temporaryOwnerApproval: {
        ...staging.temporaryOwnerApproval!,
        approvedAt: new Date(now).toISOString(),
        expiresAt: new Date(now + 60 * 24 * 60 * 60 * 1000).toISOString(),
      },
    };
    expect(() => ApprovalRecord.parse(boundaryRecord)).not.toThrow();
    expect(() =>
      ApprovalRecord.parse({
        ...boundaryRecord,
        temporaryOwnerApproval: {
          ...boundaryRecord.temporaryOwnerApproval,
          expiresAt: new Date(now + 60 * 24 * 60 * 60 * 1000 + 1).toISOString(),
        },
      }),
    ).toThrow();
  });

  it("rejects domain-ownership-only, expired, revoked, unreviewed, and tampered approvals", () => {
    // Domain ownership alone is rejected at schema boundary
    expect(() => makeApproval({ domainOwnershipOnly: true })).toThrow();

    const valid = makeApproval();
    const snapshot = createApprovalSnapshot(valid, {
      snapshotId: "snap-1",
      jobId: "job-1",
      runId: "run-1",
    });
    expect(Object.isFrozen(snapshot)).toBe(true);
    expect(Object.isFrozen(snapshot.record)).toBe(true);

    // Valid passive check succeeds
    const ok = evaluateApproval({
      approval: snapshot,
      targetUrl: "http://127.0.0.1:4173/good",
      environment: "fixture",
      requestedMode: "passive",
    });
    expect(ok.allowed).toBe(true);

    // Tampered snapshot rejected
    const tampered = {
      ...snapshot,
      record: { ...snapshot.record, operator: "attacker" },
    };
    const tamperRes = evaluateApproval({
      approval: tampered,
      targetUrl: "http://127.0.0.1:4173/good",
      environment: "fixture",
      requestedMode: "passive",
    });
    expect(tamperRes.allowed).toBe(false);
    if (!tamperRes.allowed) expect(tamperRes.code).toBe("SNAPSHOT_TAMPERED");

    // Live revocation detected even when using an already-captured snapshot
    const registry = new ApprovalRegistry();
    registry.register(valid);
    registry.revoke(valid.approvalId, {
      revokedBy: "sec-lead",
      reason: "Scope changed mid-queue",
    });
    const revokedRes = evaluateApproval({
      approval: snapshot,
      targetUrl: "http://127.0.0.1:4173/good",
      environment: "fixture",
      requestedMode: "passive",
      lookupLiveApproval: (id) => registry.get(id),
    });
    expect(revokedRes.allowed).toBe(false);
    if (!revokedRes.allowed) expect(revokedRes.code).toBe("REVOKED");

    // Expired approval rejected
    const expiredRes = evaluateApproval({
      approval: valid,
      targetUrl: "http://127.0.0.1:4173/good",
      environment: "fixture",
      requestedMode: "passive",
      now: new Date(Date.parse(valid.expiresAt) + 1_000),
    });
    expect(expiredRes.allowed).toBe(false);
    if (!expiredRes.allowed) expect(expiredRes.code).toBe("EXPIRED");

    // Authentication alone without permitted testAccountRef is denied
    const unapprovedAuth = evaluateApproval({
      approval: valid,
      targetUrl: "http://127.0.0.1:4173/good",
      environment: "fixture",
      requestedMode: "authenticated-read",
      authenticated: true,
    });
    expect(unapprovedAuth.allowed).toBe(false);
    if (!unapprovedAuth.allowed) {
      expect(unapprovedAuth.code).toBe("ACCOUNT_REF_NOT_APPROVED");
    }

    // High-impact mode remains disabled unless containment enabled AND reviewer approved
    const activeApproval = makeApproval({
      allowedModes: ["passive", "active-scan"],
      reviewer: {
        reviewerId: "sec-reviewer-1",
        status: "pending",
        approvedModes: ["passive"],
        approvedEgress: false,
      },
    });
    const disabledActive = evaluateApproval({
      approval: activeApproval,
      targetUrl: "http://127.0.0.1:4173/good",
      environment: "fixture",
      requestedMode: "active-scan",
      deeperScanningEnabled: false,
    });
    expect(disabledActive.allowed).toBe(false);
    if (!disabledActive.allowed) {
      expect(disabledActive.code).toBe("DEEPER_SCANNING_DISABLED");
    }

    const unreviewedActive = evaluateApproval({
      approval: activeApproval,
      targetUrl: "http://127.0.0.1:4173/good",
      environment: "fixture",
      requestedMode: "active-scan",
      deeperScanningEnabled: true,
    });
    expect(unreviewedActive.allowed).toBe(false);
    if (!unreviewedActive.allowed) {
      expect(unreviewedActive.code).toBe("REVIEWER_APPROVAL_REQUIRED");
    }

    // Public profiles remain non-intrusive by default
    const publicQuick = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "quick",
        target: { baseUrl: "https://example.com" },
        scope: { mode: "staging", allowedOrigins: ["https://example.com"] },
      }),
      { format: "json" },
    ).config;
    expect(isPublicProfileNonIntrusive(publicQuick)).toBe(true);
  });

  it("enforces secret payload guards, short-lived origin-bound leases, quarantine, and retention cleanup", async () => {
    expect(() =>
      assertNoPayloadSecrets({ password: "synthetic-password" }),
    ).toThrow(/forbidden secret field/i);
    expect(() =>
      assertNoPayloadSecrets({ note: "Bearer synthetic_secret_token_123456" }),
    ).toThrow(/secret-like value/i);
    expect(() => assertNoSecretCliArgs(["--token=synthetic_secret"])).toThrow(
      /credential or secret material/i,
    );
    expect(() =>
      assertNoStorageStateExport({ exportStorageState: true }),
    ).toThrow(/storageState is forbidden/i);

    const approval = makeApproval();
    const snapshot = createApprovalSnapshot(approval, {
      snapshotId: "snap-sec-1",
      jobId: "job-sec-1",
      runId: "run-sec-1",
    });

    const provider = new InMemoryLabSecretProvider();
    const syntheticLeaseSecret = "lab-ephemeral-token-987654321";
    provider.registerLabCredential("lab/users/customer-1", {
      headerName: "Authorization",
      secretValue: `Bearer ${syntheticLeaseSecret}`,
      maxTtlSeconds: 120,
    });

    const broker = new WorkerSecretBroker(provider);
    const { lease, injector } = await broker.acquireWorkerInjector({
      snapshot,
      workerKind: "security",
      targetUrl: "http://127.0.0.1:4173/good",
      requestedMode: "authenticated-read",
      accountRef: "lab-user-1",
    });

    // Origin-bound: only returns header for exact approved origin
    expect(await injector.getHeadersForOrigin("http://127.0.0.1:4173")).toEqual(
      { Authorization: `Bearer ${syntheticLeaseSecret}` },
    );
    expect(await injector.getHeadersForOrigin("https://evil.example")).toEqual(
      {},
    );

    const runRoot = await makeTempDir("owerva-artifacts-");
    const store = new EvidenceStore({
      runId: "run-sec-1",
      runRoot,
      authenticated: true,
      allowAuthenticatedCapture: false,
      activeSecretLeases: broker.getActiveLeasesForRedaction(),
      throwOnSecretLeak: true,
      onSecretLeak: async (incident) => {
        await broker.revokeForIncident({
          credentialRef: incident.credentialRef,
          leaseId: incident.leaseId,
          reason: `Quarantined incident ${incident.incidentId}`,
        });
      },
    });

    // Authenticated raw screenshots/traces disabled by default
    await expect(
      store.put({
        kind: "screenshot",
        mime: "image/png",
        content: Buffer.from("fake-png-bytes"),
        source: "worker-browser",
        sourceVersion: "0.1.0",
      }),
    ).rejects.toThrow(/disabled by default/i);

    // Accidental secret leak triggers quarantine + automatic credential revocation
    await expect(
      store.put({
        kind: "console-log",
        mime: "text/plain",
        content: `Debug dump leaked ${syntheticLeaseSecret} in output`,
        source: "worker-security",
        sourceVersion: "0.1.0",
      }),
    ).rejects.toThrow(SecretLeakQuarantinedError);

    // Credential is now revoked and unusable
    expect(
      await provider.isCredentialRevoked("lab/users/customer-1", lease.leaseId),
    ).toBe(true);
    await expect(
      injector.getHeadersForOrigin("http://127.0.0.1:4173"),
    ).rejects.toThrow(/revoked/i);

    // Quarantine record exists without raw secret
    const quarantineDir = path.join(runRoot, "quarantine");
    expect(existsSync(quarantineDir)).toBe(true);

    // Retention cleanup purges expired artifacts and blocks traversal
    const artifactsRoot = await makeTempDir("owerva-retention-");
    const expiredRun = path.join(artifactsRoot, "run-old");
    const freshRun = path.join(artifactsRoot, "run-fresh");
    await mkdir(expiredRun, { recursive: true });
    await mkdir(freshRun, { recursive: true });
    await writeFile(path.join(expiredRun, "manifest.json"), "{}", "utf8");
    await writeFile(path.join(freshRun, "manifest.json"), "{}", "utf8");
    const oldTime = new Date(Date.now() - 10_000);
    await utimes(expiredRun, oldTime, oldTime);

    const purgeRes = await purgeExpiredArtifacts({
      artifactsRoot,
      maxAgeMs: 5_000,
    });
    expect(purgeRes.deletedRunIds).toEqual(["run-old"]);
    expect(existsSync(expiredRun)).toBe(false);
    expect(existsSync(freshRun)).toBe(true);

    await expect(
      deleteRunArtifacts(artifactsRoot, "../escape"),
    ).rejects.toThrow(/Invalid runId/i);
  });

  it("checks approval before scheduling and re-checks live revocation before execution in runAudit", async () => {
    const fixture = await startFixtureServer({ host: "127.0.0.1", port: 0 });
    serverCleanups.push(fixture.close);
    const artifactsRoot = await makeTempDir("owerva-run-apr-");

    const approval = makeApproval({
      allowedOrigins: [fixture.origin],
      allowedPaths: ["/good"],
      permittedTestAccountRefs: [],
    });
    const registry = new ApprovalRegistry();
    registry.register(approval);

    const overLimitConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "quick",
        target: { baseUrl: `${fixture.origin}/good` },
        scope: {
          mode: "fixture",
          allowedOrigins: [fixture.origin],
          maxRequests: 300,
        },
        auditors: ["navigation"],
      }),
      { format: "json" },
    );

    await expect(
      runAudit({
        resolvedConfig: overLimitConfig,
        artifactsRoot,
        approval,
        lookupLiveApproval: (id) => registry.get(id),
      }),
    ).rejects.toThrow(/LIMIT_EXCEEDED/i);

    const config = makeFixtureAuditConfig(fixture.origin, {
      auditors: ["navigation"],
      scope: {
        mode: "fixture",
        allowedOrigins: [fixture.origin],
        maxRequests: 50,
        maxDurationMs: 15_000,
      },
    });
    const resolvedConfig = loadConfigFromString(JSON.stringify(config), {
      format: "json",
    });

    // Revoke during pre-execution callback -> runner must fail closed before executing auditor
    let auditorExecuted = false;
    const probeAuditor = {
      id: "navigation",
      version: "1.0.0",
      plan: () => {
        registry.revoke(approval.approvalId, {
          revokedBy: "sec-ops",
          reason: "Revoked before execution",
        });
        return [];
      },
      run: async () => {
        auditorExecuted = true;
        return AuditResult.parse({
          runId: "ignored",
          results: [],
          findings: [],
          coverage: [],
          artifacts: [],
        });
      },
    };

    await expect(
      runAudit({
        resolvedConfig,
        auditors: [probeAuditor],
        artifactsRoot,
        approval,
        lookupLiveApproval: (id) => registry.get(id),
      }),
    ).rejects.toThrow(/REVOKED/i);
    expect(auditorExecuted).toBe(false);
  });
});

describe("T30 Step 2 & 5: worker containment, forbidden sink, pressure, and cleanup", () => {
  it("builds hardened container specs and rejects host sockets, host networking, management net, and broad mounts", async () => {
    const scratchDir = await makeTempDir("owerva-scratch-");
    const sourceDir = await makeTempDir("owerva-src-");
    const config = makeFixtureAuditConfig("http://127.0.0.1:4173");
    const approval = makeApproval();
    const broker = new WorkerBroker();

    const secJob = broker.prepareJob({
      jobId: "job-c1",
      runId: "run-c1",
      workerType: "security",
      config,
      approval,
      requestedMode: "passive",
      ceilings: {
        cpus: 1,
        memoryMb: 256,
        pidsLimit: 64,
        timeoutMs: 10_000,
        scratchLimitMb: 64,
      },
    });

    const spec = buildWorkerContainerSpec({
      runtime: "podman",
      job: secJob,
      scratchHostDir: scratchDir,
    });
    expect(spec.args).toContain("--read-only");
    expect(spec.args).toContain("--cap-drop=ALL");
    expect(spec.args).toContain("--security-opt=no-new-privileges:true");
    expect(spec.args).toContain("--user=65532:65532");
    expect(spec.args).toContain("--network=untrusted_exec_net");
    expect(spec.args).toContain("--pids-limit=64");

    // Forbid host networking & management/DB networks
    for (const badNet of ["host", "mgmt_net", "db_net", "queue_net"]) {
      expect(() =>
        buildWorkerContainerSpec({
          job: secJob,
          scratchHostDir: scratchDir,
          networkName: badNet,
        }),
      ).toThrow(/Forbidden worker network/i);
    }

    // Forbid host socket or root mounts
    for (const badMount of [
      "/var/run/docker.sock",
      "/run/podman/podman.sock",
      "/",
    ]) {
      expect(() =>
        buildWorkerContainerSpec({
          job: secJob,
          scratchHostDir: badMount,
        }),
      ).toThrow(/Rejected/i);
    }

    // Source worker forces --network=none and read-only workspace mount
    const srcJob = broker.prepareJob({
      jobId: "job-s1",
      runId: "run-s1",
      workerType: "source",
      config,
      approval,
      requestedMode: "source-scan",
      sourceTarget: {
        snapshotPath: sourceDir,
        revision: "deadbeef",
        allowedExtensions: [".ts", ".json"],
        maxBytes: 1_000_000,
        allowBuildScripts: false,
      },
      ceilings: {
        cpus: 1,
        memoryMb: 256,
        pidsLimit: 64,
        timeoutMs: 10_000,
        scratchLimitMb: 64,
      },
    });
    const srcSpec = buildWorkerContainerSpec({
      job: srcJob,
      scratchHostDir: scratchDir,
    });
    expect(srcSpec.networkMode).toBe("none");
    expect(
      srcSpec.args.some((a) => a.endsWith("dst=/workspace,readonly")),
    ).toBe(true);
  });

  it("blocks controlled forbidden sink and private network in security worker", async () => {
    const sink = await startSinkServer({ host: "127.0.0.1", port: 0 });
    serverCleanups.push(sink.close);
    const fixture = await startFixtureServer({
      host: "127.0.0.1",
      port: 0,
      sinkOrigin: sink.origin,
    });
    serverCleanups.push(fixture.close);

    const approval = makeApproval({
      allowedOrigins: [fixture.origin],
      allowedPaths: ["/good", "/redirect-sink"],
    });
    const broker = new WorkerBroker();

    // Allowed fixture path succeeds
    const okConfig = makeFixtureAuditConfig(fixture.origin);
    const okJob = broker.prepareJob({
      jobId: "job-sec-ok",
      runId: "run-sec-ok",
      workerType: "security",
      config: okConfig,
      approval,
      requestedMode: "passive",
      ceilings: {
        cpus: 1,
        memoryMb: 256,
        pidsLimit: 64,
        timeoutMs: 10_000,
        scratchLimitMb: 64,
      },
    });
    const okRes = broker.acceptResult(
      okJob,
      await runSecurityWorkerJob({ jobInput: okJob }),
    );
    expect(okRes.status).toBe("completed");
    expect(okRes.cleanupCompleted).toBe(true);
    expect(okRes.result?.results[0]?.outcome).toBe("passed");

    // Redirect to forbidden sink never hits sink server
    const sinkConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "quick",
        target: { baseUrl: `${fixture.origin}/redirect-sink` },
        scope: { mode: "fixture", allowedOrigins: [fixture.origin] },
      }),
      { format: "json" },
    ).config;
    const sinkJob = broker.prepareJob({
      jobId: "job-sec-sink",
      runId: "run-sec-sink",
      workerType: "security",
      config: sinkConfig,
      approval,
      requestedMode: "passive",
      ceilings: {
        cpus: 1,
        memoryMb: 256,
        pidsLimit: 64,
        timeoutMs: 10_000,
        scratchLimitMb: 64,
      },
    });
    const sinkRes = await runSecurityWorkerJob({ jobInput: sinkJob });
    expect(sinkRes.status).toBe("completed");
    expect(sinkRes.result?.results[0]?.outcome).toBe("not-tested");
    expect(sink.requests).toHaveLength(0);

    // Private network IP denied by T11 transport even with non-fixture DNS
    const prodConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: "quick",
        target: { baseUrl: "https://target.example.com/good" },
        scope: {
          mode: "staging",
          allowedOrigins: ["https://target.example.com"],
        },
      }),
      { format: "json" },
    ).config;
    const prodApproval = makeApproval({
      environment: "staging",
      allowedOrigins: ["https://target.example.com"],
      reviewer: {
        reviewerId: "sec-reviewer-1",
        status: "approved",
        reviewedAt: new Date().toISOString(),
        writtenApprovalRef: "REVIEW-EGRESS-1",
        approvedModes: ["passive"],
        approvedEgress: true,
      },
    });
    const ssrfJob = broker.prepareJob({
      jobId: "job-sec-ssrf",
      runId: "run-sec-ssrf",
      workerType: "security",
      config: prodConfig,
      approval: prodApproval,
      requestedMode: "passive",
      requiresExternalEgress: true,
      ceilings: {
        cpus: 1,
        memoryMb: 256,
        pidsLimit: 64,
        timeoutMs: 10_000,
        scratchLimitMb: 64,
      },
    });
    let transportTouched = false;
    const ssrfRes = await runSecurityWorkerJob(
      {
        jobInput: ssrfJob,
        scopePolicyOptions: { allowNonFixtureModes: true },
      },
      {
        resolver: async () => [{ address: "169.254.169.254", family: 4 }],
        transport: async () => {
          transportTouched = true;
          return { status: 200, headers: {}, body: Buffer.from("bad") };
        },
      },
    );
    expect(transportTouched).toBe(false);
    expect(ssrfRes.result?.results[0]?.outcome).toBe("not-tested");
  });

  it("enforces source worker credential exclusion, symlink rejection, and read-only intake", async () => {
    const repoRoot = await makeTempDir("owerva-repo-");
    await writeFile(
      path.join(repoRoot, "index.ts"),
      "export const ok = 1;\n",
      "utf8",
    );
    await writeFile(
      path.join(repoRoot, ".env"),
      "SECRET=should_never_read\n",
      "utf8",
    );
    await writeFile(path.join(repoRoot, "key.pem"), "PRIVATE\n", "utf8");

    const outsideSecret = path.join(
      os.tmpdir(),
      `outside-t30-${Date.now()}.ts`,
    );
    await writeFile(outsideSecret, "export const leak = 1;\n", "utf8");
    tempDirs.push(outsideSecret);
    try {
      await symlink(outsideSecret, path.join(repoRoot, "escape.ts"));
    } catch {
      // Windows without Developer Mode may disallow symlinks
    }

    const approval = makeApproval();
    const config = makeFixtureAuditConfig("http://127.0.0.1:4173");
    const broker = new WorkerBroker();
    const job = broker.prepareJob({
      jobId: "job-src-1",
      runId: "run-src-1",
      workerType: "source",
      config,
      approval,
      requestedMode: "source-scan",
      sourceTarget: {
        snapshotPath: repoRoot,
        revision: "abc1234",
        allowedExtensions: [".ts", ".json"],
        maxBytes: 100_000,
        allowBuildScripts: false,
      },
      ceilings: {
        cpus: 1,
        memoryMb: 256,
        pidsLimit: 64,
        timeoutMs: 10_000,
        scratchLimitMb: 64,
      },
    });

    const artifactsRoot = await makeTempDir("owerva-src-art-");
    const env = await runSourceWorkerJob(
      { jobInput: job, artifactsRoot },
      { allowedSnapshotRoot: path.dirname(repoRoot) },
    );
    expect(env.status).toBe("completed");
    expect(env.cleanupCompleted).toBe(true);
    const metricsEv = env.result?.artifacts[0];
    expect(metricsEv).toBeDefined();
    if (metricsEv) {
      const readBack = await readEvidence(artifactsRoot, metricsEv);
      expect(readBack.ok).toBe(true);
      if (readBack.ok) {
        const parsed = JSON.parse(readBack.bytes.toString("utf8")) as {
          fileCount: number;
          skippedCredentials: number;
          buildScriptsExecuted: boolean;
        };
        expect(parsed.fileCount).toBe(1);
        expect(parsed.skippedCredentials).toBe(2);
        expect(parsed.buildScriptsExecuted).toBe(false);
      }
    }
  });

  it("handles worker termination, timeout resource pressure, heartbeats, and scratch cleanup", async () => {
    const approval = makeApproval();
    const config = makeFixtureAuditConfig("http://127.0.0.1:4173");
    const broker = new WorkerBroker();
    const job = broker.prepareJob({
      jobId: "job-cancel-1",
      runId: "run-cancel-1",
      workerType: "browser",
      config,
      approval,
      requestedMode: "passive",
      ceilings: {
        cpus: 1,
        memoryMb: 256,
        pidsLimit: 64,
        timeoutMs: 100,
        scratchLimitMb: 64,
      },
    });

    const heartbeats: WorkerHeartbeat[] = [];
    let observedScratchDir = "";
    let cleanupInvoked = false;

    const slowHandler: WorkerHandler = {
      workerType: "browser",
      version: "0.1.0",
      execute: (ctx) =>
        new Promise((_resolve, reject) => {
          observedScratchDir = ctx.scratchDir;
          ctx.registerCleanup(() => {
            cleanupInvoked = true;
          });
          ctx.signal.addEventListener("abort", () => {
            reject(new Error("Terminated on timeout/cancel"));
          });
        }),
    };

    const envelope = await runWorkerProcess(slowHandler, {
      jobInput: job,
      heartbeatIntervalMs: 25,
      onHeartbeat: (hb) => heartbeats.push(hb),
    });

    expect(envelope.status).toBe("cancelled");
    expect(envelope.cleanupCompleted).toBe(true);
    expect(cleanupInvoked).toBe(true);
    expect(existsSync(observedScratchDir)).toBe(false);
    expect(heartbeats.some((h) => h.state === "starting")).toBe(true);
    expect(heartbeats.some((h) => h.state === "cancelling")).toBe(true);
    expect(heartbeats.at(-1)?.state).toBe("cleaning-up");

    // Browser worker rejects missing/revoked approval before touching browser launcher
    let launcherCalled = false;
    const deniedEnv = await runBrowserWorkerJob(
      {
        jobInput: {
          ...job,
          approvalSnapshot: {
            ...job.approvalSnapshot,
            record: {
              ...job.approvalSnapshot.record,
              revoked: true,
              revokedAt: new Date().toISOString(),
              revocationReason: "Lab termination check",
            },
          },
        },
      },
      {
        browserLauncher: {
          launch: async () => {
            launcherCalled = true;
            throw new Error("Should not launch browser");
          },
        },
      },
    );
    expect(deniedEnv.status).toBe("denied");
    expect(launcherCalled).toBe(false);
  });
});
