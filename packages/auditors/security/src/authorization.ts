import { z } from "zod";
import {
  executeJourney,
  validateJourneyPlan,
  type ExecuteJourneyInput,
  type ExecuteJourneyOutput,
} from "@owerva/auditor-experience";
import type { ActiveSecretLease } from "@owerva/evidence";
import {
  ApprovalMode,
  ApprovalRecord,
  ApprovalSnapshot,
  AuditMode,
  CredentialRef,
  Environment,
  HttpMethod,
  JourneyDefinition,
  type CoverageEntry,
  type Evidence,
  type Finding,
  type Outcome,
  type Severity,
  type TestResult,
} from "@owerva/schema";
import {
  BudgetTracker,
  MUTATING_HTTP_METHODS,
  constrainedFetch,
  evaluateApproval,
  evaluateScopePolicy,
  type DnsResolver,
  type PinnedTransport,
  type ScopePolicy,
} from "@owerva/scope";

export const AUTHZ_RULE_VERSION = "1.0.0";

export const RULE_AUTHZ_ANONYMOUS = "OWERVA-SEC-AUTHZ-ANONYMOUS";
export const RULE_AUTHZ_ROLE = "OWERVA-SEC-AUTHZ-ROLE";
export const RULE_AUTHZ_OWNERSHIP = "OWERVA-SEC-AUTHZ-OWNERSHIP";
export const RULE_AUTHZ_TENANT = "OWERVA-SEC-AUTHZ-TENANT";
export const RULE_AUTHZ_SESSION_EXPIRY = "OWERVA-SEC-AUTHZ-SESSION-EXPIRY";
export const RULE_AUTHZ_WORKFLOW = "OWERVA-SEC-AUTHZ-WORKFLOW";
export const RULE_AUTHZ_MANUAL_REVIEW = "OWERVA-SEC-AUTHZ-MANUAL-REVIEW";

export const AuthorizationCheckCategory = z.enum([
  "anonymous-access",
  "role-access",
  "ownership",
  "tenant-boundary",
  "session-expiry",
  "workflow-transition",
]);
export type AuthorizationCheckCategory = z.infer<
  typeof AuthorizationCheckCategory
>;

/**
 * Reference mapping to OWASP ASVS Access Control & Session Expiry verification sections
 * for senior reviewer sign-off traceability.
 */
export const OWASP_ASVS_ACCESS_CONTROL_SECTIONS: Readonly<
  Record<
    AuthorizationCheckCategory,
    {
      readonly asvsSection: string;
      readonly requirementSummary: string;
    }
  >
> = {
  "anonymous-access": {
    asvsSection: "ASVS V4.1.1 / V4.1.5",
    requirementSummary:
      "Enforce fail-closed access control so unauthenticated requests cannot reach protected resources.",
  },
  "role-access": {
    asvsSection: "ASVS V4.1.2 / V4.2.1",
    requirementSummary:
      "Enforce role-based function-level authorization consistently on administrative and staff endpoints.",
  },
  ownership: {
    asvsSection: "ASVS V4.2.2",
    requirementSummary:
      "Verify anti-IDOR object ownership controls within the same tenant before returning or mutating records.",
  },
  "tenant-boundary": {
    asvsSection: "ASVS V4.1.3 / V4.2.2",
    requirementSummary:
      "Isolate multi-tenant store records and private files across tenant boundaries.",
  },
  "session-expiry": {
    asvsSection: "ASVS V3.3.1 / V3.3.2",
    requirementSummary:
      "Reject expired or invalidated sessions on protected endpoints without fallback access.",
  },
  "workflow-transition": {
    asvsSection: "ASVS V4.2.1 / V4.3.2",
    requirementSummary:
      "Enforce authorized workflow state transitions, privilege separation, and explicit synthetic cleanup.",
  },
};

const FORBIDDEN_HEADER_NAMES = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "set-cookie",
  "x-api-key",
  "x-auth-token",
  "x-session-token",
]);

const FORBIDDEN_SECRET_FIELD_KEYS = new Set([
  "password",
  "passwd",
  "secret",
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "apikey",
  "api_key",
  "authorization",
  "cookie",
  "set-cookie",
  "privatekey",
  "private_key",
]);

const SECRET_VALUE_PATTERN =
  /(-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{8,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})/i;

function containsInlineSecret(value: unknown): string | null {
  if (typeof value === "string") {
    if (SECRET_VALUE_PATTERN.test(value)) {
      return "Inline secret/token pattern is forbidden in expectation definitions";
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      const reason = containsInlineSecret(item);
      if (reason) return reason;
    }
    return null;
  }
  if (typeof value === "object" && value !== null) {
    for (const [k, v] of Object.entries(value)) {
      if (FORBIDDEN_SECRET_FIELD_KEYS.has(k.toLowerCase())) {
        return `Forbidden secret field '${k}' in expectation definition`;
      }
      const reason = containsInlineSecret(v);
      if (reason) return reason;
    }
  }
  return null;
}

const SafeHeadersSchema = z
  .record(z.string().min(1), z.string())
  .superRefine((headers, ctx) => {
    for (const [key, value] of Object.entries(headers)) {
      if (FORBIDDEN_HEADER_NAMES.has(key.toLowerCase())) {
        ctx.addIssue({
          code: "custom",
          path: [key],
          message: `Credential header '${key}' cannot be embedded in expectation matrices; use credentialRef`,
        });
      }
      if (SECRET_VALUE_PATTERN.test(value)) {
        ctx.addIssue({
          code: "custom",
          path: [key],
          message: `Secret-like header value in '${key}' is forbidden`,
        });
      }
    }
  });

export const AuthorizationIdentitySpec = z
  .object({
    id: z.string().min(1),
    kind: z.enum(["anonymous", "authenticated", "expired-session"]),
    role: z.string().min(1),
    tenantId: z.string().min(1).optional(),
    accountRef: z.string().min(1).optional(),
    credentialRef: CredentialRef.optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.kind !== "anonymous") {
      if (!val.accountRef) {
        ctx.addIssue({
          code: "custom",
          path: ["accountRef"],
          message: `Identity '${val.id}' (${val.kind}) requires an approved accountRef`,
        });
      }
      if (!val.credentialRef) {
        ctx.addIssue({
          code: "custom",
          path: ["credentialRef"],
          message: `Identity '${val.id}' (${val.kind}) requires an opaque credentialRef`,
        });
      }
    }
  });
export type AuthorizationIdentitySpec = z.infer<
  typeof AuthorizationIdentitySpec
>;

export const SyntheticCleanupSpec = z
  .object({
    method: z.enum(["DELETE", "POST"]),
    pathTemplate: z.string().startsWith("/"),
    identityId: z.string().min(1),
    expectedStatuses: z.array(z.number().int().min(200).max(499)).min(1),
    verifyAbsencePathTemplate: z.string().startsWith("/").optional(),
    body: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();
export type SyntheticCleanupSpec = z.infer<typeof SyntheticCleanupSpec>;

export const SyntheticWriteSpec = z
  .object({
    syntheticMarker: z.literal(true),
    createResponseIdPath: z.string().min(1).optional(),
    cleanup: SyntheticCleanupSpec,
  })
  .strict();
export type SyntheticWriteSpec = z.infer<typeof SyntheticWriteSpec>;

export const ExpectedHttpOutcome = z
  .object({
    allowed: z.boolean(),
    statuses: z.array(z.number().int().min(100).max(599)).min(1),
    bodyIncludes: z.array(z.string().min(1)).optional(),
    bodyExcludes: z.array(z.string().min(1)).optional(),
    jsonEquals: z.record(z.string(), z.unknown()).optional(),
  })
  .strict();
export type ExpectedHttpOutcome = z.infer<typeof ExpectedHttpOutcome>;

export const AuthorizationExpectationRule = z
  .object({
    id: z.string().min(1),
    description: z.string().min(1),
    category: AuthorizationCheckCategory,
    asvsRef: z.string().min(1).optional(),
    identityId: z.string().min(1),
    method: HttpMethod.default("GET"),
    path: z.string().startsWith("/"),
    headers: SafeHeadersSchema.optional(),
    body: z.record(z.string(), z.unknown()).optional(),
    policyStatus: z.enum(["defined", "unknown"]).default("defined"),
    manualReviewReason: z.string().min(1).optional(),
    expected: ExpectedHttpOutcome,
    syntheticWrite: SyntheticWriteSpec.optional(),
    journey: JourneyDefinition.optional(),
  })
  .strict()
  .superRefine((rule, ctx) => {
    const bodySecretErr = containsInlineSecret(rule.body);
    if (bodySecretErr) {
      ctx.addIssue({
        code: "custom",
        path: ["body"],
        message: bodySecretErr,
      });
    }

    if (MUTATING_HTTP_METHODS.has(rule.method)) {
      if (!rule.syntheticWrite) {
        ctx.addIssue({
          code: "custom",
          path: ["syntheticWrite"],
          message: `Mutating method '${rule.method}' on rule '${rule.id}' requires explicit syntheticWrite metadata and cleanup`,
        });
      }
      if (!rule.body || rule.body.synthetic !== true) {
        ctx.addIssue({
          code: "custom",
          path: ["body"],
          message: `Mutating rule '${rule.id}' must mark payload with synthetic: true`,
        });
      }
    }
  });
export type AuthorizationExpectationRule = z.infer<
  typeof AuthorizationExpectationRule
>;

export const AuthorizationMatrix = z
  .object({
    version: z.literal(1),
    applicationId: z.string().min(1),
    environment: AuditMode,
    description: z.string().min(1),
    requiresOwnerApproval: z.boolean().default(true),
    requiresStagingFixturesAndOwnerCredentials: z.boolean().default(false),
    identities: z.array(AuthorizationIdentitySpec).min(1),
    rules: z.array(AuthorizationExpectationRule).min(1),
  })
  .strict()
  .superRefine((matrix, ctx) => {
    const identityIds = new Set<string>();
    for (let i = 0; i < matrix.identities.length; i += 1) {
      const id = matrix.identities[i]!.id;
      if (identityIds.has(id)) {
        ctx.addIssue({
          code: "custom",
          path: ["identities", i, "id"],
          message: `Duplicate identity id '${id}'`,
        });
      }
      identityIds.add(id);
    }

    const ruleIds = new Set<string>();
    for (let i = 0; i < matrix.rules.length; i += 1) {
      const rule = matrix.rules[i]!;
      if (ruleIds.has(rule.id)) {
        ctx.addIssue({
          code: "custom",
          path: ["rules", i, "id"],
          message: `Duplicate rule id '${rule.id}'`,
        });
      }
      ruleIds.add(rule.id);

      if (!identityIds.has(rule.identityId)) {
        ctx.addIssue({
          code: "custom",
          path: ["rules", i, "identityId"],
          message: `Rule '${rule.id}' references unknown identity '${rule.identityId}'`,
        });
      }

      if (
        rule.syntheticWrite &&
        !identityIds.has(rule.syntheticWrite.cleanup.identityId)
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["rules", i, "syntheticWrite", "cleanup", "identityId"],
          message: `Cleanup on rule '${rule.id}' references unknown identity '${rule.syntheticWrite.cleanup.identityId}'`,
        });
      }
    }
  });
export type AuthorizationMatrix = z.infer<typeof AuthorizationMatrix>;

export function parseAuthorizationMatrix(raw: unknown): AuthorizationMatrix {
  return AuthorizationMatrix.parse(raw);
}

/**
 * Structural interface compatible with WorkerSecretBroker from @owerva/core
 * (kept decoupled to prevent circular workspace dependencies).
 */
export interface AuthorizationSecretBroker {
  acquireWorkerInjector(input: {
    readonly snapshot: ApprovalSnapshot;
    readonly workerKind: "browser" | "security" | "source";
    readonly targetUrl: string;
    readonly requestedMode: ApprovalMode;
    readonly accountRef: string;
    readonly deeperScanningEnabled?: boolean;
    readonly lookupLiveApproval?: (
      approvalId: string,
    ) => ApprovalRecord | undefined;
    readonly now?: Date;
  }): Promise<{
    readonly lease: {
      readonly leaseId: string;
      readonly credentialRef: string;
      readonly expiresAt: string;
    };
    readonly injector: {
      getHeadersForOrigin(origin: string): Promise<Record<string, string>>;
    };
  }>;
  getActiveLeasesForRedaction(): readonly ActiveSecretLease[];
}

export interface RecordAuthorizationEvidence {
  (input: {
    readonly kind: "network-log" | "metrics" | "screenshot" | "trace";
    readonly mime: string;
    readonly content: Buffer | string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
    readonly authenticated?: boolean;
    readonly allowAuthenticatedCapture?: boolean;
  }): Promise<Evidence>;
}

export interface AuthorizationRuleObservation {
  readonly ruleId: string;
  readonly owaspRuleId: string;
  readonly category: AuthorizationCheckCategory;
  readonly identityId: string;
  readonly method: string;
  readonly path: string;
  readonly outcome: Outcome;
  readonly expectedStatuses: readonly number[];
  readonly observedStatus?: number;
  readonly cleanupExecuted: boolean;
  readonly cleanupVerifiedAbsent?: boolean;
  readonly reason?: string;
  readonly evidenceIds: readonly string[];
}

export interface VerifyAuthorizationMatrixInput {
  readonly runId: string;
  readonly baseUrl: string;
  readonly matrix: AuthorizationMatrix;
  readonly policy: ScopePolicy | null | undefined;
  readonly budget: BudgetTracker;
  readonly approval: ApprovalRecord | ApprovalSnapshot | null | undefined;
  readonly secretBroker?: AuthorizationSecretBroker;
  readonly recordEvidence: RecordAuthorizationEvidence;
  readonly environment?: Environment;
  readonly includeWrites?: boolean;
  readonly deeperScanningEnabled?: boolean;
  readonly stagingFixturesReady?: boolean;
  readonly ownerCredentialsSupplied?: boolean;
  readonly executeBrowserJourneys?: boolean;
  readonly journeyExecutor?: (
    input: ExecuteJourneyInput,
  ) => Promise<ExecuteJourneyOutput>;
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
  readonly resolver?: DnsResolver;
  readonly transport?: PinnedTransport;
  readonly now?: Date;
  readonly signal?: AbortSignal;
}

export interface VerifyAuthorizationMatrixOutput {
  readonly applicationId: string;
  readonly outcome: Outcome;
  readonly results: readonly TestResult[];
  readonly findings: readonly Finding[];
  readonly coverage: readonly CoverageEntry[];
  readonly artifacts: readonly Evidence[];
  readonly observations: readonly AuthorizationRuleObservation[];
}

export function mapCategoryToRuleId(
  category: AuthorizationCheckCategory,
): string {
  switch (category) {
    case "anonymous-access":
      return RULE_AUTHZ_ANONYMOUS;
    case "role-access":
      return RULE_AUTHZ_ROLE;
    case "ownership":
      return RULE_AUTHZ_OWNERSHIP;
    case "tenant-boundary":
      return RULE_AUTHZ_TENANT;
    case "session-expiry":
      return RULE_AUTHZ_SESSION_EXPIRY;
    case "workflow-transition":
      return RULE_AUTHZ_WORKFLOW;
  }
}

function severityForCategory(category: AuthorizationCheckCategory): Severity {
  switch (category) {
    case "tenant-boundary":
    case "role-access":
    case "ownership":
      return "high";
    case "anonymous-access":
    case "session-expiry":
    case "workflow-transition":
      return "high";
  }
}

function stripControlCharacters(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (
      code === 0x09 ||
      code === 0x0a ||
      code === 0x0d ||
      (code >= 0x20 && code !== 0x7f)
    ) {
      out += raw[i];
    }
  }
  return out;
}

/**
 * Sanitizes authorization evidence payloads so no leased tokens, cookies,
 * authorization headers, or credential materials are ever persisted.
 */
export function sanitizeAuthEvidenceText(
  raw: string,
  activeLeases: readonly ActiveSecretLease[] = [],
  maxLength = 256,
): string {
  let text = stripControlCharacters(raw);
  for (const lease of activeLeases) {
    if (lease.secretValue.length >= 4 && text.includes(lease.secretValue)) {
      text = text.split(lease.secretValue).join("[REDACTED-LEASE]");
    }
    const bare = lease.secretValue
      .replace(/^(?:Bearer|Basic|Token)\s+/i, "")
      .trim();
    if (bare.length >= 4 && text.includes(bare)) {
      text = text.split(bare).join("[REDACTED-LEASE]");
    }
  }
  text = text
    .replace(
      /\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{4,}/gi,
      "$1 [REDACTED]",
    )
    .replace(
      /\b(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*[:=]\s*[^\r\n,;]+/gi,
      "$1: [REDACTED]",
    )
    .replace(
      /("(?:password|secret|token|access_token|refresh_token|authorization|cookie|api_key|apiKey)"\s*:\s*)"[^"]*"/gi,
      '$1"[REDACTED]"',
    );
  const trimmed = text.trim();
  if (trimmed.length <= maxLength) {
    return trimmed;
  }
  return `${trimmed.slice(0, maxLength)}...[TRUNCATED]`;
}

function sanitizeResponseHeaders(
  headers: Readonly<Record<string, string | string[] | undefined>>,
  activeLeases: readonly ActiveSecretLease[],
): Record<string, string> {
  const safe: Record<string, string> = {};
  for (const [key, val] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (FORBIDDEN_HEADER_NAMES.has(lower)) {
      safe[lower] = "[REDACTED-HEADER]";
      continue;
    }
    const rawStr = Array.isArray(val) ? val.join(", ") : (val ?? "");
    safe[lower] = sanitizeAuthEvidenceText(rawStr, activeLeases, 128);
  }
  return safe;
}

function extractJsonPath(obj: unknown, dotPath: string): string | undefined {
  let curr: unknown = obj;
  for (const segment of dotPath.split(".")) {
    if (typeof curr !== "object" || curr === null || !(segment in curr)) {
      return undefined;
    }
    curr = (curr as Record<string, unknown>)[segment];
  }
  return typeof curr === "string" && curr.trim().length > 0
    ? curr.trim()
    : undefined;
}

function applyTemplate(
  template: string,
  createdId: string | undefined,
): string {
  if (template.includes("{createdId}")) {
    if (!createdId) {
      throw new Error(
        `Cleanup template '${template}' requires createdId from response`,
      );
    }
    return template.replaceAll("{createdId}", encodeURIComponent(createdId));
  }
  return template;
}

function isApprovalSnapshotLike(
  approval: ApprovalRecord | ApprovalSnapshot,
): approval is ApprovalSnapshot {
  return "snapshotId" in approval && "record" in approval;
}

function isJsonSubsetEqual(
  actualObj: unknown,
  expectedSubset: Readonly<Record<string, unknown>>,
): string | null {
  if (typeof actualObj !== "object" || actualObj === null) {
    return "Response body is not a JSON object";
  }
  const actual = actualObj as Record<string, unknown>;
  for (const [k, expectedVal] of Object.entries(expectedSubset)) {
    if (actual[k] !== expectedVal) {
      return `JSON field '${k}' expected ${JSON.stringify(expectedVal)}, observed ${JSON.stringify(actual[k])}`;
    }
  }
  return null;
}

function denyAllRules(input: {
  readonly applicationId: string;
  readonly rules: readonly AuthorizationExpectationRule[];
  readonly baseUrl: string;
  readonly environment: Environment;
  readonly reason: string;
}): VerifyAuthorizationMatrixOutput {
  const { applicationId, rules, baseUrl, environment, reason } = input;
  const results: TestResult[] = [];
  const coverage: CoverageEntry[] = [];
  const observations: AuthorizationRuleObservation[] = [];

  for (const rule of rules) {
    const owaspRuleId =
      rule.policyStatus === "unknown"
        ? RULE_AUTHZ_MANUAL_REVIEW
        : `${mapCategoryToRuleId(rule.category)}.${rule.id}`;
    results.push({
      ruleId: owaspRuleId,
      ruleVersion: AUTHZ_RULE_VERSION,
      targetId: `${baseUrl}${rule.path}`,
      outcome: "not-tested",
      evidenceIds: [],
      reason,
    });
    coverage.push({
      targetId: `${baseUrl}${rule.path}`,
      ruleId: owaspRuleId,
      environment,
      planned: false,
      outcome: "not-tested",
      reason,
    });
    observations.push({
      ruleId: rule.id,
      owaspRuleId,
      category: rule.category,
      identityId: rule.identityId,
      method: rule.method,
      path: rule.path,
      outcome: "not-tested",
      expectedStatuses: rule.expected.statuses,
      cleanupExecuted: false,
      reason,
      evidenceIds: [],
    });
  }

  return {
    applicationId,
    outcome: "not-tested",
    results,
    findings: [],
    coverage,
    artifacts: [],
    observations,
  };
}

/**
 * Verifies role, tenant, ownership, session-expiry, and workflow authorization rules
 * against an explicit expectation matrix using approved test identity references,
 * constrained HTTP transport, and optional T21 scripted UI journeys.
 *
 * Fails closed on missing/rejected approvals, missing staging owner credentials,
 * or out-of-scope targets. Unknown policies classify as manual-review, never vulnerabilities.
 */
export async function verifyAuthorizationMatrix(
  rawInput: VerifyAuthorizationMatrixInput,
): Promise<VerifyAuthorizationMatrixOutput> {
  const matrix = parseAuthorizationMatrix(rawInput.matrix);
  const {
    runId,
    baseUrl,
    policy,
    budget,
    approval,
    secretBroker,
    recordEvidence,
    environment = {
      browser: "chromium",
      viewport: { width: 1280, height: 800 },
    },
    includeWrites = false,
    deeperScanningEnabled = false,
    stagingFixturesReady = false,
    ownerCredentialsSupplied = false,
    executeBrowserJourneys = false,
    journeyExecutor = executeJourney,
    lookupLiveApproval,
    resolver,
    transport,
    now,
    signal,
  } = rawInput;

  const baseDecision = evaluateScopePolicy(policy, baseUrl);
  if (!baseDecision.allowed) {
    return denyAllRules({
      applicationId: matrix.applicationId,
      rules: matrix.rules,
      baseUrl,
      environment,
      reason: `Scope policy denied execution: ${baseDecision.reason}`,
    });
  }

  if (policy && matrix.environment !== policy.mode) {
    return denyAllRules({
      applicationId: matrix.applicationId,
      rules: matrix.rules,
      baseUrl: baseDecision.normalized,
      environment,
      reason: `Matrix environment '${matrix.environment}' does not match scope mode '${policy.mode}'`,
    });
  }

  // Staging / real application safeguard (Step 3)
  if (matrix.requiresStagingFixturesAndOwnerCredentials) {
    if (!stagingFixturesReady || !ownerCredentialsSupplied) {
      return denyAllRules({
        applicationId: matrix.applicationId,
        rules: matrix.rules,
        baseUrl: baseDecision.normalized,
        environment,
        reason:
          "Refused real/staging execution: owner-supplied staging fixtures and test credentials are required",
      });
    }
  }

  const normalizedOrigin = baseDecision.url.origin;
  const requiresExternalEgress = matrix.environment !== "fixture";

  // Fail-closed baseline approval gate before issuing any request or credential lease
  const baselineApprovalCheck = evaluateApproval({
    approval,
    targetUrl: baseDecision.normalized,
    environment: matrix.environment,
    requestedMode: "passive",
    requestedMethod: "GET",
    requiresExternalEgress,
    deeperScanningEnabled,
    ...(lookupLiveApproval ? { lookupLiveApproval } : {}),
    ...(now ? { now } : {}),
  });

  if (!baselineApprovalCheck.allowed) {
    return denyAllRules({
      applicationId: matrix.applicationId,
      rules: matrix.rules,
      baseUrl: baseDecision.normalized,
      environment,
      reason: `Approval denied (${baselineApprovalCheck.code}): ${baselineApprovalCheck.reason}`,
    });
  }

  if (
    matrix.requiresOwnerApproval &&
    baselineApprovalCheck.record.reviewer.status !== "approved"
  ) {
    return denyAllRules({
      applicationId: matrix.applicationId,
      rules: matrix.rules,
      baseUrl: baseDecision.normalized,
      environment,
      reason: `Approval denied (REVIEWER_APPROVAL_REQUIRED): Reviewer approval status is '${baselineApprovalCheck.record.reviewer.status}'`,
    });
  }

  const identityById = new Map(matrix.identities.map((id) => [id.id, id]));

  // Execute read-only rules before any authorized synthetic write rules (Step 2)
  const orderedRules = [
    ...matrix.rules.filter((r) => !MUTATING_HTTP_METHODS.has(r.method)),
    ...matrix.rules.filter((r) => MUTATING_HTTP_METHODS.has(r.method)),
  ];

  const results: TestResult[] = [];
  const findings: Finding[] = [];
  const coverage: CoverageEntry[] = [];
  const artifacts: Evidence[] = [];
  const observations: AuthorizationRuleObservation[] = [];

  const getRedactionLeases = (): readonly ActiveSecretLease[] =>
    secretBroker ? secretBroker.getActiveLeasesForRedaction() : [];

  const resolveHeadersForIdentity = async (
    identity: AuthorizationIdentitySpec,
    targetUrl: string,
    mode: ApprovalMode,
    method: z.infer<typeof HttpMethod>,
  ): Promise<
    | { readonly ok: true; readonly headers: Record<string, string> }
    | { readonly ok: false; readonly reason: string }
  > => {
    if (identity.kind === "anonymous") {
      return { ok: true, headers: {} };
    }

    const idCheck = evaluateApproval({
      approval,
      targetUrl,
      environment: matrix.environment,
      requestedMode: mode,
      requestedMethod: method,
      authenticated: true,
      requestedTestAccountRef: identity.accountRef,
      requiresExternalEgress,
      deeperScanningEnabled,
      ...(lookupLiveApproval ? { lookupLiveApproval } : {}),
      ...(now ? { now } : {}),
    });

    if (!idCheck.allowed) {
      return {
        ok: false,
        reason: `Identity '${identity.id}' denied by approval (${idCheck.code}): ${idCheck.reason}`,
      };
    }

    if (!secretBroker) {
      return {
        ok: false,
        reason: `Secret broker required for authenticated identity '${identity.id}'`,
      };
    }

    if (!approval || !isApprovalSnapshotLike(approval)) {
      return {
        ok: false,
        reason:
          "Immutable ApprovalSnapshot is required to acquire short-lived credential leases",
      };
    }

    try {
      const { injector } = await secretBroker.acquireWorkerInjector({
        snapshot: approval,
        workerKind: "security",
        targetUrl,
        requestedMode: mode,
        accountRef: identity.accountRef!,
        deeperScanningEnabled,
        ...(lookupLiveApproval ? { lookupLiveApproval } : {}),
        ...(now ? { now } : {}),
      });
      const injected = await injector.getHeadersForOrigin(normalizedOrigin);
      return { ok: true, headers: injected };
    } catch (err) {
      return {
        ok: false,
        reason: sanitizeAuthEvidenceText(
          err instanceof Error ? err.message : String(err),
          getRedactionLeases(),
        ),
      };
    }
  };

  const recordSanitizedRuleEvidence = async (
    rule: AuthorizationExpectationRule,
    payload: Record<string, unknown>,
    authenticated: boolean,
  ): Promise<Evidence> => {
    const activeLeases = getRedactionLeases();
    const serialized = sanitizeAuthEvidenceText(
      JSON.stringify(payload, null, 2),
      activeLeases,
      8192,
    );
    const ev = await recordEvidence({
      kind: "network-log",
      mime: "application/json",
      content: serialized,
      source: "security-authorization-auditor",
      sourceVersion: AUTHZ_RULE_VERSION,
      hint: `authz-${rule.id}`,
      authenticated,
      allowAuthenticatedCapture: false,
    });
    artifacts.push(ev);
    return ev;
  };

  for (const rule of orderedRules) {
    if (signal?.aborted || budget.cancelled) {
      const reason = "Authorization verification aborted or budget cancelled";
      const owaspRuleId = `${mapCategoryToRuleId(rule.category)}.${rule.id}`;
      results.push({
        ruleId: owaspRuleId,
        ruleVersion: AUTHZ_RULE_VERSION,
        targetId: `${normalizedOrigin}${rule.path}`,
        outcome: "not-tested",
        evidenceIds: [],
        reason,
      });
      coverage.push({
        targetId: `${normalizedOrigin}${rule.path}`,
        ruleId: owaspRuleId,
        environment,
        planned: true,
        outcome: "not-tested",
        reason,
      });
      observations.push({
        ruleId: rule.id,
        owaspRuleId,
        category: rule.category,
        identityId: rule.identityId,
        method: rule.method,
        path: rule.path,
        outcome: "not-tested",
        expectedStatuses: rule.expected.statuses,
        cleanupExecuted: false,
        reason,
        evidenceIds: [],
      });
      continue;
    }

    const targetUrl = new URL(rule.path, baseDecision.normalized).toString();

    // Unknown policy -> manual-review, NEVER vulnerability (Step 3)
    if (rule.policyStatus === "unknown") {
      const reason =
        rule.manualReviewReason ??
        `Policy for '${rule.id}' (${rule.method} ${rule.path}) is unknown; requires owner clarification rather than automated vulnerability classification.`;
      const ev = await recordSanitizedRuleEvidence(
        rule,
        {
          applicationId: matrix.applicationId,
          ruleId: rule.id,
          category: rule.category,
          policyStatus: "unknown",
          method: rule.method,
          path: rule.path,
          reason,
        },
        false,
      );
      results.push({
        ruleId: `${RULE_AUTHZ_MANUAL_REVIEW}.${rule.id}`,
        ruleVersion: AUTHZ_RULE_VERSION,
        targetId: targetUrl,
        outcome: "manual-review",
        evidenceIds: [ev.id],
        reason,
      });
      coverage.push({
        targetId: targetUrl,
        ruleId: `${RULE_AUTHZ_MANUAL_REVIEW}.${rule.id}`,
        environment,
        planned: true,
        outcome: "manual-review",
        reason,
      });
      findings.push({
        observationId: `obs-${runId}-authz-mr-${rule.id}`,
        ruleId: `${RULE_AUTHZ_MANUAL_REVIEW}.${rule.id}`,
        ruleVersion: AUTHZ_RULE_VERSION,
        targetId: targetUrl,
        location: { url: targetUrl },
        environment,
        severity: "info",
        confidence: "low",
        verification: "manual-review",
        lifecycle: "open",
        evidenceIds: [ev.id],
        expected: "Explicit owner-approved authorization expectation",
        actual: reason,
        remediation:
          "Confirm intended role/tenant policy with application owner and update the approved expectation matrix.",
        manualReviewReason: reason,
      });
      observations.push({
        ruleId: rule.id,
        owaspRuleId: `${RULE_AUTHZ_MANUAL_REVIEW}.${rule.id}`,
        category: rule.category,
        identityId: rule.identityId,
        method: rule.method,
        path: rule.path,
        outcome: "manual-review",
        expectedStatuses: rule.expected.statuses,
        cleanupExecuted: false,
        reason,
        evidenceIds: [ev.id],
      });
      continue;
    }

    const owaspRuleId = `${mapCategoryToRuleId(rule.category)}.${rule.id}`;
    const isMutating = MUTATING_HTTP_METHODS.has(rule.method);

    if (isMutating && !includeWrites) {
      const reason =
        "Write assertions skipped in read-only mode (requires includeWrites=true with synthetic data and cleanup)";
      results.push({
        ruleId: owaspRuleId,
        ruleVersion: AUTHZ_RULE_VERSION,
        targetId: targetUrl,
        outcome: "not-tested",
        evidenceIds: [],
        reason,
      });
      coverage.push({
        targetId: targetUrl,
        ruleId: owaspRuleId,
        environment,
        planned: false,
        outcome: "not-tested",
        reason,
      });
      observations.push({
        ruleId: rule.id,
        owaspRuleId,
        category: rule.category,
        identityId: rule.identityId,
        method: rule.method,
        path: rule.path,
        outcome: "not-tested",
        expectedStatuses: rule.expected.statuses,
        cleanupExecuted: false,
        reason,
        evidenceIds: [],
      });
      continue;
    }

    const identity = identityById.get(rule.identityId)!;
    const requestedMode: ApprovalMode = isMutating
      ? "authenticated-write"
      : identity.kind === "anonymous"
        ? "passive"
        : "authenticated-read";

    const authHeadersRes = await resolveHeadersForIdentity(
      identity,
      targetUrl,
      requestedMode,
      rule.method,
    );
    if (!authHeadersRes.ok) {
      results.push({
        ruleId: owaspRuleId,
        ruleVersion: AUTHZ_RULE_VERSION,
        targetId: targetUrl,
        outcome: "not-tested",
        evidenceIds: [],
        reason: authHeadersRes.reason,
      });
      coverage.push({
        targetId: targetUrl,
        ruleId: owaspRuleId,
        environment,
        planned: false,
        outcome: "not-tested",
        reason: authHeadersRes.reason,
      });
      observations.push({
        ruleId: rule.id,
        owaspRuleId,
        category: rule.category,
        identityId: rule.identityId,
        method: rule.method,
        path: rule.path,
        outcome: "not-tested",
        expectedStatuses: rule.expected.statuses,
        cleanupExecuted: false,
        reason: authHeadersRes.reason,
        evidenceIds: [],
      });
      continue;
    }

    // Validate optional T21 scripted UI journey before any network action
    if (rule.journey) {
      try {
        validateJourneyPlan(rule.journey, {
          policy: policy!,
          baseUrl: baseDecision.normalized,
          allowWriteActions: includeWrites && isMutating,
        });
      } catch (err) {
        const reason = `Scripted journey validation failed: ${
          err instanceof Error ? err.message : String(err)
        }`;
        results.push({
          ruleId: owaspRuleId,
          ruleVersion: AUTHZ_RULE_VERSION,
          targetId: targetUrl,
          outcome: "not-tested",
          evidenceIds: [],
          reason,
        });
        coverage.push({
          targetId: targetUrl,
          ruleId: owaspRuleId,
          environment,
          planned: true,
          outcome: "not-tested",
          reason,
        });
        observations.push({
          ruleId: rule.id,
          owaspRuleId,
          category: rule.category,
          identityId: rule.identityId,
          method: rule.method,
          path: rule.path,
          outcome: "not-tested",
          expectedStatuses: rule.expected.statuses,
          cleanupExecuted: false,
          reason,
          evidenceIds: [],
        });
        continue;
      }
    }

    const requestHeaders: Record<string, string> = {
      ...(rule.headers ?? {}),
      ...authHeadersRes.headers,
    };
    const requestBody =
      rule.body !== undefined ? JSON.stringify(rule.body) : undefined;
    if (requestBody !== undefined && !requestHeaders["Content-Type"]) {
      requestHeaders["Content-Type"] = "application/json";
    }

    let createdId: string | undefined;
    let cleanupExecuted = false;
    let cleanupVerifiedAbsent: boolean | undefined;
    let cleanupError: string | undefined;
    let fetchRes: Awaited<ReturnType<typeof constrainedFetch>> | undefined;

    try {
      fetchRes = await constrainedFetch(targetUrl, {
        policy,
        budget,
        category: "navigation",
        method: rule.method,
        headers: requestHeaders,
        ...(requestBody !== undefined ? { body: requestBody } : {}),
        followRedirects: false,
        ...(resolver ? { resolver } : {}),
        ...(transport ? { transport } : {}),
      });

      if (
        fetchRes.outcome === "completed" &&
        rule.syntheticWrite?.createResponseIdPath &&
        fetchRes.status >= 200 &&
        fetchRes.status < 300
      ) {
        try {
          const parsedBody = JSON.parse(fetchRes.body.toString("utf8"));
          createdId = extractJsonPath(
            parsedBody,
            rule.syntheticWrite.createResponseIdPath,
          );
        } catch {
          // Handled during assertion check below
        }
      }
    } finally {
      if (isMutating && rule.syntheticWrite) {
        const shouldRunCleanup =
          !rule.syntheticWrite.cleanup.pathTemplate.includes("{createdId}") ||
          createdId !== undefined;

        if (shouldRunCleanup) {
          cleanupExecuted = true;
          try {
            const cleanupSpec = rule.syntheticWrite.cleanup;
            const cleanupPath = applyTemplate(
              cleanupSpec.pathTemplate,
              createdId,
            );
            const cleanupUrl = new URL(
              cleanupPath,
              baseDecision.normalized,
            ).toString();
            const cleanupIdentity = identityById.get(cleanupSpec.identityId)!;
            const cleanupHeadersRes = await resolveHeadersForIdentity(
              cleanupIdentity,
              cleanupUrl,
              "authenticated-write",
              cleanupSpec.method,
            );

            if (!cleanupHeadersRes.ok) {
              cleanupError = `Cleanup auth failed: ${cleanupHeadersRes.reason}`;
            } else {
              const cleanupHeaders: Record<string, string> = {
                ...cleanupHeadersRes.headers,
              };
              const cleanupBodyStr = cleanupSpec.body
                ? JSON.stringify(cleanupSpec.body)
                : undefined;
              if (cleanupBodyStr !== undefined) {
                cleanupHeaders["Content-Type"] = "application/json";
              }
              const cleanupRes = await constrainedFetch(cleanupUrl, {
                policy,
                budget,
                category: "navigation",
                method: cleanupSpec.method,
                headers: cleanupHeaders,
                ...(cleanupBodyStr !== undefined
                  ? { body: cleanupBodyStr }
                  : {}),
                followRedirects: false,
                ...(resolver ? { resolver } : {}),
                ...(transport ? { transport } : {}),
              });
              if (cleanupRes.outcome !== "completed") {
                cleanupError = `Cleanup did not complete: ${cleanupRes.reason}`;
              } else if (
                !cleanupSpec.expectedStatuses.includes(cleanupRes.status)
              ) {
                cleanupError = `Cleanup returned HTTP ${cleanupRes.status}, expected one of [${cleanupSpec.expectedStatuses.join(", ")}]`;
              } else if (cleanupSpec.verifyAbsencePathTemplate) {
                const verifyPath = applyTemplate(
                  cleanupSpec.verifyAbsencePathTemplate,
                  createdId,
                );
                const verifyUrl = new URL(
                  verifyPath,
                  baseDecision.normalized,
                ).toString();
                const verifyRes = await constrainedFetch(verifyUrl, {
                  policy,
                  budget,
                  category: "navigation",
                  method: "GET",
                  headers: cleanupHeaders,
                  followRedirects: false,
                  ...(resolver ? { resolver } : {}),
                  ...(transport ? { transport } : {}),
                });
                if (
                  verifyRes.outcome === "completed" &&
                  (verifyRes.status === 404 || verifyRes.status === 410)
                ) {
                  cleanupVerifiedAbsent = true;
                } else {
                  cleanupVerifiedAbsent = false;
                  cleanupError =
                    verifyRes.outcome === "completed"
                      ? `Synthetic record still accessible after cleanup (HTTP ${verifyRes.status})`
                      : `Cleanup verification failed: ${verifyRes.reason}`;
                }
              }
            }
          } catch (err) {
            cleanupError = err instanceof Error ? err.message : String(err);
          }
        }
      }
    }

    if (!fetchRes || fetchRes.outcome !== "completed") {
      const outcome: Outcome = fetchRes?.outcome ?? "scanner-error";
      const reason = sanitizeAuthEvidenceText(
        fetchRes?.reason ?? "Transport did not complete",
        getRedactionLeases(),
      );
      results.push({
        ruleId: owaspRuleId,
        ruleVersion: AUTHZ_RULE_VERSION,
        targetId: targetUrl,
        outcome,
        evidenceIds: [],
        reason,
      });
      coverage.push({
        targetId: targetUrl,
        ruleId: owaspRuleId,
        environment,
        planned: true,
        outcome,
        reason,
      });
      observations.push({
        ruleId: rule.id,
        owaspRuleId,
        category: rule.category,
        identityId: rule.identityId,
        method: rule.method,
        path: rule.path,
        outcome,
        expectedStatuses: rule.expected.statuses,
        cleanupExecuted,
        ...(cleanupVerifiedAbsent !== undefined
          ? { cleanupVerifiedAbsent }
          : {}),
        reason,
        evidenceIds: [],
      });
      continue;
    }

    // Evaluate optional T21 browser journey if explicitly enabled
    let journeyFailureReason: string | undefined;
    const journeyEvidenceIds: string[] = [];
    if (rule.journey && executeBrowserJourneys) {
      const journeyOut = await journeyExecutor({
        runId,
        baseUrl: baseDecision.normalized,
        journey: rule.journey,
        scope: { policy: policy!, budget },
        environment,
        allowWriteActions: includeWrites && isMutating,
        recordTrace: false,
        includeScreenReaderChecklist: false,
        recordEvidence: async (evInput) => {
          const ev = await recordEvidence({
            ...evInput,
            authenticated: identity.kind !== "anonymous",
            allowAuthenticatedCapture: false,
          });
          artifacts.push(ev);
          return ev;
        },
        ...(signal ? { signal } : {}),
      });
      journeyEvidenceIds.push(...journeyOut.artifacts.map((a) => a.id));
      if (journeyOut.outcome !== "passed") {
        const failedStep = journeyOut.steps.find((s) => s.outcome === "failed");
        journeyFailureReason = failedStep
          ? `Journey step '${failedStep.stepId}' failed: ${failedStep.observed}`
          : `Journey '${journeyOut.journeyId}' outcome was '${journeyOut.outcome}'`;
      }
    }

    const activeLeases = getRedactionLeases();
    const rawBodyStr = fetchRes.body.toString("utf8");
    const mismatches: string[] = [];

    if (!rule.expected.statuses.includes(fetchRes.status)) {
      mismatches.push(
        `Expected HTTP status in [${rule.expected.statuses.join(", ")}], observed HTTP ${fetchRes.status}`,
      );
    }

    if (rule.expected.bodyIncludes) {
      for (const needle of rule.expected.bodyIncludes) {
        if (!rawBodyStr.includes(needle)) {
          mismatches.push(
            `Expected response body to include "${sanitizeAuthEvidenceText(needle, activeLeases, 64)}"`,
          );
        }
      }
    }

    if (rule.expected.bodyExcludes) {
      for (const forbidden of rule.expected.bodyExcludes) {
        if (rawBodyStr.includes(forbidden)) {
          mismatches.push(
            `Response body leaked forbidden string "${sanitizeAuthEvidenceText(forbidden, activeLeases, 64)}"`,
          );
        }
      }
    }

    if (rule.expected.jsonEquals) {
      try {
        const parsed = JSON.parse(rawBodyStr);
        const diff = isJsonSubsetEqual(parsed, rule.expected.jsonEquals);
        if (diff) {
          mismatches.push(diff);
        }
      } catch {
        mismatches.push("Expected JSON response body could not be parsed");
      }
    }

    if (cleanupError) {
      mismatches.push(`Synthetic cleanup failure: ${cleanupError}`);
    }

    if (journeyFailureReason) {
      mismatches.push(journeyFailureReason);
    }

    const evidenceRecord = await recordSanitizedRuleEvidence(
      rule,
      {
        applicationId: matrix.applicationId,
        ruleId: rule.id,
        owaspRuleId,
        asvsRef:
          rule.asvsRef ??
          OWASP_ASVS_ACCESS_CONTROL_SECTIONS[rule.category].asvsSection,
        category: rule.category,
        identity: {
          id: identity.id,
          kind: identity.kind,
          role: identity.role,
          ...(identity.tenantId ? { tenantId: identity.tenantId } : {}),
          ...(identity.accountRef ? { accountRef: identity.accountRef } : {}),
        },
        request: {
          method: rule.method,
          url: targetUrl,
          syntheticWrite: isMutating,
        },
        expected: {
          allowed: rule.expected.allowed,
          statuses: rule.expected.statuses,
        },
        observed: {
          status: fetchRes.status,
          headers: sanitizeResponseHeaders(fetchRes.headers, activeLeases),
          bodyPreview: sanitizeAuthEvidenceText(rawBodyStr, activeLeases, 200),
        },
        cleanup: {
          executed: cleanupExecuted,
          ...(cleanupVerifiedAbsent !== undefined
            ? { verifiedAbsent: cleanupVerifiedAbsent }
            : {}),
          ...(cleanupError ? { error: cleanupError } : {}),
        },
        mismatches,
      },
      identity.kind !== "anonymous",
    );

    const ruleEvidenceIds = [evidenceRecord.id, ...journeyEvidenceIds];
    const passed = mismatches.length === 0;
    const outcome: Outcome = passed ? "passed" : "failed";
    const mismatchSummary = mismatches.join("; ");

    results.push({
      ruleId: owaspRuleId,
      ruleVersion: AUTHZ_RULE_VERSION,
      targetId: targetUrl,
      outcome,
      evidenceIds: ruleEvidenceIds,
      ...(passed ? {} : { reason: mismatchSummary }),
    });
    coverage.push({
      targetId: targetUrl,
      ruleId: owaspRuleId,
      environment,
      planned: true,
      outcome,
      ...(passed ? {} : { reason: mismatchSummary }),
    });

    if (!passed) {
      findings.push({
        observationId: `obs-${runId}-authz-${rule.id}`,
        ruleId: owaspRuleId,
        ruleVersion: AUTHZ_RULE_VERSION,
        targetId: targetUrl,
        location: { url: targetUrl },
        environment,
        severity: severityForCategory(rule.category),
        confidence: "high",
        verification: "verified",
        lifecycle: "open",
        evidenceIds: ruleEvidenceIds,
        expected: `${rule.description} (HTTP ${rule.expected.statuses.join("/")})`,
        actual: sanitizeAuthEvidenceText(mismatchSummary, activeLeases, 300),
        remediation: `Enforce ${OWASP_ASVS_ACCESS_CONTROL_SECTIONS[rule.category].asvsSection} access control for '${rule.path}' and verify '${rule.category}' boundaries.`,
      });
    }

    observations.push({
      ruleId: rule.id,
      owaspRuleId,
      category: rule.category,
      identityId: rule.identityId,
      method: rule.method,
      path: rule.path,
      outcome,
      expectedStatuses: rule.expected.statuses,
      observedStatus: fetchRes.status,
      cleanupExecuted,
      ...(cleanupVerifiedAbsent !== undefined ? { cleanupVerifiedAbsent } : {}),
      ...(passed ? {} : { reason: mismatchSummary }),
      evidenceIds: ruleEvidenceIds,
    });
  }

  const hasScannerError = results.some((r) => r.outcome === "scanner-error");
  const hasFailed = results.some((r) => r.outcome === "failed");
  const hasManualReview = results.some((r) => r.outcome === "manual-review");
  const hasPassed = results.some((r) => r.outcome === "passed");

  const overallOutcome: Outcome = hasScannerError
    ? "scanner-error"
    : hasFailed
      ? "failed"
      : hasManualReview
        ? "manual-review"
        : hasPassed
          ? "passed"
          : "not-tested";

  return {
    applicationId: matrix.applicationId,
    outcome: overallOutcome,
    results,
    findings,
    coverage,
    artifacts,
    observations,
  };
}
