import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { validateJourneyPlan } from "../packages/auditors/experience/dist/index.js";
import {
  ELANDRO_GALLERY_ENQUIRY_JOURNEY,
  ELANDRO_STAGING_SCENARIO,
  OWASP_ASVS_ACCESS_CONTROL_SECTIONS,
  POBEMA_STAGING_MATRIX,
  RULE_AUTHZ_MANUAL_REVIEW,
  createElandroStagingMatrix,
  parseAuthorizationMatrix,
  sanitizeAuthEvidenceText,
  verifyAuthorizationMatrix,
} from "../packages/auditors/security/dist/index.js";
import { loadConfigFromString } from "../packages/config/dist/index.js";
import {
  InMemoryLabSecretProvider,
  WorkerSecretBroker,
} from "../packages/core/dist/index.js";
import {
  EvidenceStore,
  readEvidence,
} from "../packages/evidence/dist/index.js";
import { ApprovalRecord, AuditResult } from "../packages/schema/dist/index.js";
import {
  ApprovalRegistry,
  BudgetTracker,
  createApprovalSnapshot,
  createScopePolicy,
  type PinnedTransport,
} from "../packages/scope/dist/index.js";
import {
  AUTH_FIXTURE_SYNTHETIC_TOKENS,
  startAuthFixtureServer,
} from "../fixtures/auth-app/server.mjs";

const tempDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((fn) => fn()));
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

async function makeTempDir(prefix = "owerva-t32-"): Promise<string> {
  const dir = await mkdtemp(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeAuthFixtureScope(
  origin: string,
  mode: "fixture" | "staging" = "fixture",
  allowNonFixtureModes = false,
) {
  const resolved = loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: "fixture",
      target: { baseUrl: origin },
      scope: {
        mode,
        allowedOrigins: [origin],
        maxPages: 10,
        maxRequests: 200,
      },
    }),
    { format: "json" },
  );
  const policy = createScopePolicy(resolved.config, { allowNonFixtureModes })!;
  const budget = new BudgetTracker(resolved.config.scope);
  return { policy, budget };
}

function makeFixtureApproval(
  origin: string,
  overrides: Record<string, unknown> = {},
): ApprovalRecord {
  const now = Date.now();
  return ApprovalRecord.parse({
    approvalId: "apr-t32-auth-001",
    project: "owevra-auth-lab",
    operator: "sec-operator-1",
    permissionReference: "AUTHZ-T32-2026-001",
    permissionBasis: "lab-fixture-policy",
    domainOwnershipOnly: false,
    environment: "fixture",
    allowedOrigins: [origin],
    allowedModes: ["passive", "authenticated-read", "authenticated-write"],
    allowedMethods: ["GET", "HEAD", "POST", "PATCH", "DELETE"],
    limits: {
      maxRequestsPerSecond: 20,
      maxRequests: 200,
      maxDurationMs: 30_000,
      maxPages: 20,
      maxBytes: 5_000_000,
    },
    permittedTestAccountRefs: [
      {
        accountRef: "auth-app-user-alpha",
        role: "ordinary-user",
        credentialRef: "lab/auth-app/user-alpha",
        maxTtlSeconds: 300,
        allowedOrigins: [origin],
      },
      {
        accountRef: "auth-app-user-beta",
        role: "ordinary-user",
        credentialRef: "lab/auth-app/user-beta",
        maxTtlSeconds: 300,
        allowedOrigins: [origin],
      },
      {
        accountRef: "auth-app-admin",
        role: "admin",
        credentialRef: "lab/auth-app/admin",
        maxTtlSeconds: 300,
        allowedOrigins: [origin],
      },
      {
        accountRef: "auth-app-expired-alpha",
        role: "ordinary-user",
        credentialRef: "lab/auth-app/expired-alpha",
        maxTtlSeconds: 300,
        allowedOrigins: [origin],
      },
    ],
    issuedAt: new Date(now - 60_000).toISOString(),
    expiresAt: new Date(now + 3_600_000).toISOString(),
    revoked: false,
    reviewer: {
      reviewerId: "senior-sec-reviewer",
      status: "approved",
      reviewedAt: new Date(now - 30_000).toISOString(),
      writtenApprovalRef: "REVIEW-T32-001",
      approvedModes: ["passive", "authenticated-read", "authenticated-write"],
      approvedEgress: false,
    },
    ...overrides,
  });
}

function makeLabBroker(): WorkerSecretBroker {
  const provider = new InMemoryLabSecretProvider();
  for (const [credentialRef, secretValue] of Object.entries(
    AUTH_FIXTURE_SYNTHETIC_TOKENS,
  )) {
    provider.registerLabCredential(credentialRef, {
      headerName: "Authorization",
      secretValue,
      maxTtlSeconds: 300,
    });
  }
  return new WorkerSecretBroker(provider);
}

async function loadExpectedAccessMatrix() {
  const raw = await readFile(
    path.resolve("fixtures/auth-app/expected-access.json"),
    "utf8",
  );
  return parseAuthorizationMatrix(JSON.parse(raw));
}

describe("T32: Role, tenant, ownership, session expiry & workflow authorization auditor", () => {
  it("passes the known-good auth-app access matrix (read-only first, then gated synthetic writes with verified cleanup and zero credential leaks)", async () => {
    const server = await startAuthFixtureServer({
      host: "127.0.0.1",
      port: 0,
      variant: "known-good",
    });
    cleanups.push(server.close);

    const runRoot = await makeTempDir();
    const matrix = await loadExpectedAccessMatrix();
    const approval = makeFixtureApproval(server.origin);
    const snapshot = createApprovalSnapshot(approval, {
      snapshotId: "snap-t32-good",
      jobId: "job-t32-good",
      runId: "run-t32-good",
    });
    const broker = makeLabBroker();
    const store = new EvidenceStore({
      runId: "run-t32-good",
      runRoot,
      throwOnSecretLeak: true,
    });

    // 1. Read-only pass first (writes skipped safely)
    const readOnlyScope = makeAuthFixtureScope(server.origin, "fixture");
    const readOnlyOut = await verifyAuthorizationMatrix({
      runId: "run-t32-good-ro",
      baseUrl: server.origin,
      matrix,
      policy: readOnlyScope.policy,
      budget: readOnlyScope.budget,
      approval: snapshot,
      secretBroker: broker,
      recordEvidence: (ev) => store.put(ev),
      includeWrites: false,
    });

    expect(readOnlyOut.findings).toHaveLength(0);
    const readOnlyObs = readOnlyOut.observations.filter(
      (o) => o.method === "GET",
    );
    expect(readOnlyObs.length).toBeGreaterThanOrEqual(10);
    expect(readOnlyObs.every((o) => o.outcome === "passed")).toBe(true);
    const skippedWriteObs = readOnlyOut.observations.filter(
      (o) => o.method !== "GET",
    );
    expect(skippedWriteObs.every((o) => o.outcome === "not-tested")).toBe(true);

    // 2. Authorized synthetic writes with explicit expected outcome and cleanup
    const writeScope = makeAuthFixtureScope(server.origin, "fixture");
    const fullOut = await verifyAuthorizationMatrix({
      runId: "run-t32-good",
      baseUrl: server.origin,
      matrix,
      policy: writeScope.policy,
      budget: writeScope.budget,
      approval: snapshot,
      secretBroker: broker,
      recordEvidence: (ev) => store.put(ev),
      includeWrites: true,
      deeperScanningEnabled: true,
    });

    expect(fullOut.outcome).toBe("passed");
    expect(fullOut.findings).toHaveLength(0);
    expect(fullOut.observations.every((o) => o.outcome === "passed")).toBe(
      true,
    );

    const createRuleObs = fullOut.observations.find(
      (o) => o.ruleId === "user-alpha-create-synthetic-order-with-cleanup",
    );
    expect(createRuleObs?.cleanupExecuted).toBe(true);
    expect(createRuleObs?.cleanupVerifiedAbsent).toBe(true);

    // Verify synthetic cleanup left zero created records behind in the fixture app
    expect(server.getSyntheticOrderIds()).toHaveLength(0);
    expect(server.getOrderCount()).toBe(3);

    // Verify AuditResult contract & zero test credentials leaked into any evidence file
    const parsedAudit = AuditResult.parse({
      runId: "run-t32-good",
      results: [...fullOut.results],
      findings: [...fullOut.findings],
      coverage: [...fullOut.coverage],
      artifacts: [...fullOut.artifacts],
    });
    expect(parsedAudit.artifacts.length).toBeGreaterThan(0);

    for (const artifact of parsedAudit.artifacts) {
      const readRes = await readEvidence(runRoot, artifact);
      expect(readRes.ok).toBe(true);
      if (readRes.ok) {
        const text = readRes.bytes.toString("utf8");
        for (const token of Object.values(AUTH_FIXTURE_SYNTHETIC_TOKENS)) {
          const bare = token.replace(/^Bearer\s+/i, "");
          expect(text).not.toContain(token);
          expect(text).not.toContain(bare);
        }
      }
    }
  });

  it("detects seeded mismatches in failing fixture and generates sanitized evidence records without leaking credentials", async () => {
    const server = await startAuthFixtureServer({
      host: "127.0.0.1",
      port: 0,
      variant: "failing",
    });
    cleanups.push(server.close);

    const runRoot = await makeTempDir();
    const matrix = await loadExpectedAccessMatrix();
    const approval = makeFixtureApproval(server.origin);
    const snapshot = createApprovalSnapshot(approval, {
      snapshotId: "snap-t32-fail",
      jobId: "job-t32-fail",
      runId: "run-t32-fail",
    });
    const broker = makeLabBroker();
    const store = new EvidenceStore({
      runId: "run-t32-fail",
      runRoot,
      throwOnSecretLeak: true,
    });
    const scope = makeAuthFixtureScope(server.origin, "fixture");

    const out = await verifyAuthorizationMatrix({
      runId: "run-t32-fail",
      baseUrl: server.origin,
      matrix,
      policy: scope.policy,
      budget: scope.budget,
      approval: snapshot,
      secretBroker: broker,
      recordEvidence: (ev) => store.put(ev),
      includeWrites: true,
      deeperScanningEnabled: true,
    });

    expect(out.outcome).toBe("failed");
    const failedRuleIds = new Set(
      out.observations
        .filter((o) => o.outcome === "failed")
        .map((o) => o.ruleId),
    );
    expect(failedRuleIds).toContain("anon-store-beta-orders-denied");
    expect(failedRuleIds).toContain("user-alpha-admin-api-denied");
    expect(failedRuleIds).toContain("user-alpha-peer-same-store-order-denied");
    expect(failedRuleIds).toContain(
      "user-alpha-cross-tenant-private-file-denied",
    );
    expect(failedRuleIds).toContain("user-beta-cross-tenant-orders-denied");
    expect(failedRuleIds).toContain("expired-session-me-denied");
    expect(failedRuleIds).toContain(
      "user-alpha-cannot-approve-submitted-order",
    );

    // Every finding must be verified and backed by sanitized evidence
    expect(out.findings.length).toBeGreaterThanOrEqual(7);
    for (const finding of out.findings) {
      expect(finding.verification).toBe("verified");
      expect(finding.evidenceIds.length).toBeGreaterThan(0);
      const serialized = JSON.stringify(finding);
      for (const token of Object.values(AUTH_FIXTURE_SYNTHETIC_TOKENS)) {
        const bare = token.replace(/^Bearer\s+/i, "");
        expect(serialized).not.toContain(token);
        expect(serialized).not.toContain(bare);
      }
    }

    for (const artifact of out.artifacts) {
      const readRes = await readEvidence(runRoot, artifact);
      expect(readRes.ok).toBe(true);
      if (readRes.ok) {
        const text = readRes.bytes.toString("utf8");
        for (const token of Object.values(AUTH_FIXTURE_SYNTHETIC_TOKENS)) {
          const bare = token.replace(/^Bearer\s+/i, "");
          expect(text).not.toContain(token);
          expect(text).not.toContain(bare);
        }
      }
    }

    // Synthetic write cleanup still leaves zero synthetic orders in failing mode
    expect(server.getSyntheticOrderIds()).toHaveLength(0);
  });

  it("prevents execution when approval is missing, rejected, or revoked (zero requests sent)", async () => {
    const matrix = await loadExpectedAccessMatrix();
    const origin = "http://127.0.0.1:4175";
    const runRoot = await makeTempDir();
    const store = new EvidenceStore({ runId: "run-t32-denied", runRoot });

    let transportCalls = 0;
    const spyTransport: PinnedTransport = async () => {
      transportCalls += 1;
      return { status: 200, headers: {}, body: Buffer.from("{}") };
    };

    // 1. Rejected senior reviewer approval
    const rejectedApproval = makeFixtureApproval(origin, {
      reviewer: {
        reviewerId: "senior-sec-reviewer",
        status: "rejected",
        approvedModes: [],
        approvedEgress: false,
        notes: "Scope too broad",
      },
    });
    const scope1 = makeAuthFixtureScope(origin, "fixture");
    const rejectedOut = await verifyAuthorizationMatrix({
      runId: "run-t32-rejected",
      baseUrl: origin,
      matrix,
      policy: scope1.policy,
      budget: scope1.budget,
      approval: createApprovalSnapshot(rejectedApproval, {
        snapshotId: "snap-rej",
        jobId: "job-rej",
        runId: "run-t32-rejected",
      }),
      secretBroker: makeLabBroker(),
      recordEvidence: (ev) => store.put(ev),
      transport: spyTransport,
      resolver: async () => [{ address: "127.0.0.1", family: 4 }],
    });

    expect(rejectedOut.outcome).toBe("not-tested");
    expect(rejectedOut.results.every((r) => r.outcome === "not-tested")).toBe(
      true,
    );
    expect(transportCalls).toBe(0);

    // 2. Revoked approval mid-queue
    const valid = makeFixtureApproval(origin);
    const registry = new ApprovalRegistry();
    registry.register(valid);
    registry.revoke(valid.approvalId, {
      revokedBy: "sec-lead",
      reason: "Emergency revocation",
    });
    const scope2 = makeAuthFixtureScope(origin, "fixture");
    const revokedOut = await verifyAuthorizationMatrix({
      runId: "run-t32-revoked",
      baseUrl: origin,
      matrix,
      policy: scope2.policy,
      budget: scope2.budget,
      approval: createApprovalSnapshot(valid, {
        snapshotId: "snap-rev",
        jobId: "job-rev",
        runId: "run-t32-revoked",
      }),
      secretBroker: makeLabBroker(),
      recordEvidence: (ev) => store.put(ev),
      lookupLiveApproval: (id) => registry.get(id),
      transport: spyTransport,
      resolver: async () => [{ address: "127.0.0.1", family: 4 }],
    });

    expect(revokedOut.outcome).toBe("not-tested");
    expect(transportCalls).toBe(0);

    // 3. Missing approval (fail closed)
    const scope3 = makeAuthFixtureScope(origin, "fixture");
    const missingOut = await verifyAuthorizationMatrix({
      runId: "run-t32-missing",
      baseUrl: origin,
      matrix,
      policy: scope3.policy,
      budget: scope3.budget,
      approval: null,
      recordEvidence: (ev) => store.put(ev),
      transport: spyTransport,
    });
    expect(missingOut.outcome).toBe("not-tested");
    expect(transportCalls).toBe(0);
  });

  it("models ELANDRO and POBEMA staging scenarios fail-closed without owner fixtures/credentials and classifies unknown policies as manual-review", async () => {
    expect(ELANDRO_STAGING_SCENARIO.environment).toBe("staging");
    expect(
      ELANDRO_STAGING_SCENARIO.requiresStagingFixturesAndOwnerCredentials,
    ).toBe(true);
    expect(POBEMA_STAGING_MATRIX.environment).toBe("staging");
    expect(
      POBEMA_STAGING_MATRIX.requiresStagingFixturesAndOwnerCredentials,
    ).toBe(true);

    // Verify ELANDRO T21 journey plan validates cleanly against an approved staging scope
    const elandroOrigin = "https://staging-elandro.example";
    const elandroScope = makeAuthFixtureScope(elandroOrigin, "staging", true);
    const validatedJourney = validateJourneyPlan(
      ELANDRO_GALLERY_ENQUIRY_JOURNEY,
      {
        policy: elandroScope.policy,
        baseUrl: elandroOrigin,
        allowWriteActions: false,
      },
    );
    expect(validatedJourney.steps).toHaveLength(6);

    const runRoot = await makeTempDir();
    const store = new EvidenceStore({
      runId: "run-t32-staging-guard",
      runRoot,
    });
    let outboundCalls = 0;
    const spyTransport: PinnedTransport = async () => {
      outboundCalls += 1;
      return { status: 200, headers: {}, body: Buffer.from("{}") };
    };

    const stagingApproval = makeFixtureApproval(elandroOrigin, {
      environment: "staging",
      reviewer: {
        reviewerId: "senior-sec-reviewer",
        status: "approved",
        reviewedAt: new Date(Date.now() - 10_000).toISOString(),
        writtenApprovalRef: "REVIEW-STAGING-001",
        approvedModes: ["passive", "authenticated-read", "authenticated-write"],
        approvedEgress: true,
      },
    });

    // Even with a valid staging ScopePolicy & ApprovalSnapshot, missing stagingFixturesReady/ownerCredentialsSupplied prevents connecting
    const elandroRefused = await verifyAuthorizationMatrix({
      runId: "run-t32-elandro-refused",
      baseUrl: elandroOrigin,
      matrix: ELANDRO_STAGING_SCENARIO,
      policy: elandroScope.policy,
      budget: elandroScope.budget,
      approval: createApprovalSnapshot(stagingApproval, {
        snapshotId: "snap-elandro",
        jobId: "job-elandro",
        runId: "run-t32-elandro-refused",
      }),
      stagingFixturesReady: false,
      ownerCredentialsSupplied: false,
      recordEvidence: (ev) => store.put(ev),
      transport: spyTransport,
    });

    expect(elandroRefused.outcome).toBe("not-tested");
    expect(outboundCalls).toBe(0);

    // POBEMA refuses without non-fixture mode enabled
    const pobemaOrigin = "https://staging-pobema.example";
    const pobemaBlockedScope = makeAuthFixtureScope(
      pobemaOrigin,
      "staging",
      false,
    );
    const pobemaRefused = await verifyAuthorizationMatrix({
      runId: "run-t32-pobema-refused",
      baseUrl: pobemaOrigin,
      matrix: POBEMA_STAGING_MATRIX,
      policy: pobemaBlockedScope.policy,
      budget: pobemaBlockedScope.budget,
      approval: null,
      recordEvidence: (ev) => store.put(ev),
      transport: spyTransport,
    });
    expect(pobemaRefused.outcome).toBe("not-tested");
    expect(outboundCalls).toBe(0);

    // Unknown policy classifies as manual-review (never vulnerability) + journeyExecutor integration
    const server = await startAuthFixtureServer({
      host: "127.0.0.1",
      port: 0,
      variant: "known-good",
    });
    cleanups.push(server.close);

    const elandroFixtureMatrix = createElandroStagingMatrix({
      environment: "fixture",
    });
    const unknownAndJourneyMatrix = parseAuthorizationMatrix({
      version: 1,
      applicationId: "elandro-lab-subset",
      environment: "fixture",
      description:
        "Subset testing T21 journey hook and unknown policy classification",
      requiresOwnerApproval: true,
      requiresStagingFixturesAndOwnerCredentials: false,
      identities: elandroFixtureMatrix.identities,
      rules: [
        {
          ...elandroFixtureMatrix.rules[0]!,
          path: "/stores/store-alpha/gallery",
          journey: {
            ...ELANDRO_GALLERY_ENQUIRY_JOURNEY,
            steps: [
              {
                id: "open-gallery-page",
                action: "navigate",
                path: "/stores/store-alpha/gallery",
              },
              ...ELANDRO_GALLERY_ENQUIRY_JOURNEY.steps.slice(1),
            ],
          },
        },
        elandroFixtureMatrix.rules.find((r) => r.policyStatus === "unknown")!,
      ],
    });

    const labScope = makeAuthFixtureScope(server.origin, "fixture");
    const labApproval = makeFixtureApproval(server.origin);
    let journeyInvoked = false;
    const mixedOut = await verifyAuthorizationMatrix({
      runId: "run-t32-unknown-policy",
      baseUrl: server.origin,
      matrix: unknownAndJourneyMatrix,
      policy: labScope.policy,
      budget: labScope.budget,
      approval: createApprovalSnapshot(labApproval, {
        snapshotId: "snap-mixed",
        jobId: "job-mixed",
        runId: "run-t32-unknown-policy",
      }),
      executeBrowserJourneys: true,
      journeyExecutor: async (jInput) => {
        journeyInvoked = true;
        return {
          journeyId: "elandro-gallery-enquiry-flow",
          outcome: "passed",
          steps: [],
          results: [],
          findings: [],
          coverage: [],
          artifacts: [],
          traceNote: `Simulated T21 journey against ${jInput.baseUrl}`,
        };
      },
      recordEvidence: (ev) => store.put(ev),
    });

    expect(journeyInvoked).toBe(true);
    expect(mixedOut.outcome).toBe("manual-review");
    const unknownObs = mixedOut.observations.find(
      (o) => o.ruleId === "elandro-embargoed-preview-policy-unknown",
    );
    expect(unknownObs?.outcome).toBe("manual-review");
    expect(unknownObs?.owaspRuleId).toContain(RULE_AUTHZ_MANUAL_REVIEW);

    expect(mixedOut.findings).toHaveLength(1);
    expect(mixedOut.findings[0]?.verification).toBe("manual-review");
    expect(mixedOut.findings[0]?.severity).toBe("info");
    expect(mixedOut.findings[0]?.manualReviewReason).toBeTruthy();
  });

  it("rejects inline credentials, unsafe headers, and mutating rules without synthetic cleanup", () => {
    expect(() =>
      parseAuthorizationMatrix({
        version: 1,
        applicationId: "bad-secret-matrix",
        environment: "fixture",
        description: "Should reject inline Authorization header",
        identities: [{ id: "anon", kind: "anonymous", role: "anonymous" }],
        rules: [
          {
            id: "r1",
            description: "Bad rule",
            category: "role-access",
            identityId: "anon",
            method: "GET",
            path: "/api/me",
            headers: { Authorization: "Bearer secret-value-12345" },
            expected: { allowed: false, statuses: [401] },
          },
        ],
      }),
    ).toThrow();

    expect(() =>
      parseAuthorizationMatrix({
        version: 1,
        applicationId: "bad-write-matrix",
        environment: "fixture",
        description: "Should reject mutating write without synthetic cleanup",
        identities: [{ id: "anon", kind: "anonymous", role: "anonymous" }],
        rules: [
          {
            id: "w1",
            description: "Uncleaned POST",
            category: "workflow-transition",
            identityId: "anon",
            method: "POST",
            path: "/api/orders",
            body: { synthetic: true },
            expected: { allowed: true, statuses: [201] },
          },
        ],
      }),
    ).toThrow();

    const scrubbed = sanitizeAuthEvidenceText(
      "Authorization: Bearer secret-lease-value Cookie: lab_session=xyz123",
      [{ credentialRef: "lab/test", secretValue: "Bearer secret-lease-value" }],
    );
    expect(scrubbed).not.toContain("secret-lease-value");
    expect(scrubbed).not.toContain("xyz123");
    expect(Object.keys(OWASP_ASVS_ACCESS_CONTROL_SECTIONS)).toHaveLength(6);
  });
});
