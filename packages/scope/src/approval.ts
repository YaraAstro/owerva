import { createHash } from "node:crypto";
import {
  ApprovalRecord,
  ApprovalSnapshot,
  type ApprovalLimits,
  type ApprovalMode,
  type AuditConfig,
  type AuditMode,
  type HttpMethod,
  type Sha256Hex,
  type TestAccountRef,
} from "@owerva/schema";
import { parseAndValidateUrl } from "./url.js";

export const HIGH_IMPACT_APPROVAL_MODES: ReadonlySet<ApprovalMode> = new Set([
  "active-scan",
  "authenticated-write",
]);

export const MUTATING_HTTP_METHODS: ReadonlySet<HttpMethod> = new Set([
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
]);

export type ApprovalDenialCode =
  | "MISSING_APPROVAL"
  | "INVALID_APPROVAL"
  | "SNAPSHOT_TAMPERED"
  | "DOMAIN_OWNERSHIP_INSUFFICIENT"
  | "REVOKED"
  | "EXPIRED"
  | "NOT_YET_VALID"
  | "ENVIRONMENT_MISMATCH"
  | "ORIGIN_NOT_APPROVED"
  | "PATH_NOT_APPROVED"
  | "MODE_NOT_APPROVED"
  | "METHOD_NOT_APPROVED"
  | "ACCOUNT_REF_NOT_APPROVED"
  | "REVIEWER_APPROVAL_REQUIRED"
  | "EGRESS_APPROVAL_REQUIRED"
  | "DEEPER_SCANNING_DISABLED"
  | "LIMIT_EXCEEDED";

export interface ApprovalEvaluationRequest {
  readonly approval: ApprovalRecord | ApprovalSnapshot | null | undefined;
  readonly targetUrl: string;
  readonly environment: AuditMode;
  readonly requestedMode: ApprovalMode;
  readonly requestedMethod?: HttpMethod;
  readonly authenticated?: boolean;
  readonly requestedTestAccountRef?: string;
  readonly requiresExternalEgress?: boolean;
  readonly deeperScanningEnabled?: boolean;
  readonly requestedLimits?: Partial<
    Pick<
      ApprovalLimits,
      | "maxRequestsPerSecond"
      | "maxRequests"
      | "maxDurationMs"
      | "maxPages"
      | "maxBytes"
    >
  >;
  readonly now?: Date | string;
  /**
   * Optional live lookup so execution checks detect revocations or expirations
   * that occurred after the immutable job snapshot was captured.
   */
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
}

export type ApprovalEvaluationResult =
  | {
      readonly allowed: true;
      readonly approvalId: string;
      readonly record: ApprovalRecord;
      readonly enforcedLimits: ApprovalLimits;
      readonly permittedAccountRef?: TestAccountRef;
    }
  | {
      readonly allowed: false;
      readonly code: ApprovalDenialCode;
      readonly reason: string;
    };

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sortJsonValue(item));
  }
  if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const child = record[key];
      if (child !== undefined) {
        sorted[key] = sortJsonValue(child);
      }
    }
    return sorted;
  }
  return value;
}

function deepFreeze<T>(value: T): Readonly<T> {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) {
      deepFreeze(child);
    }
  }
  return value;
}

export function hashApprovalRecord(record: ApprovalRecord): Sha256Hex {
  const canonical = JSON.stringify(sortJsonValue(record));
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

function isApprovalSnapshot(
  value: ApprovalRecord | ApprovalSnapshot,
): value is ApprovalSnapshot {
  return (
    typeof value === "object" &&
    value !== null &&
    "snapshotId" in value &&
    "record" in value
  );
}

/**
 * Captures an immutable, digest-verified approval snapshot for a specific job/run.
 */
export function createApprovalSnapshot(
  recordInput: ApprovalRecord,
  options: {
    readonly snapshotId: string;
    readonly jobId: string;
    readonly runId: string;
    readonly capturedAt?: Date | string;
  },
): Readonly<ApprovalSnapshot> {
  const parsed = ApprovalRecord.parse(recordInput);
  const capturedAt =
    options.capturedAt instanceof Date
      ? options.capturedAt.toISOString()
      : (options.capturedAt ?? new Date().toISOString());

  const snapshot = ApprovalSnapshot.parse({
    snapshotId: options.snapshotId,
    jobId: options.jobId,
    runId: options.runId,
    capturedAt,
    approvalDigest: hashApprovalRecord(parsed),
    record: parsed,
    immutable: true,
  });

  return deepFreeze(snapshot);
}

function deny(
  code: ApprovalDenialCode,
  reason: string,
): ApprovalEvaluationResult {
  return { allowed: false, code, reason };
}

/**
 * Evaluates whether an ApprovalRecord or ApprovalSnapshot authorizes an action.
 * Fails closed on missing, tampered, revoked, expired, or out-of-scope records.
 * A short-lived staging owner decision may temporarily replace independent review.
 */
export function evaluateApproval(
  request: ApprovalEvaluationRequest,
): ApprovalEvaluationResult {
  if (!request.approval) {
    return deny(
      "MISSING_APPROVAL",
      "Explicit ApprovalRecord is required (fail closed)",
    );
  }

  let record: ApprovalRecord;
  try {
    if (isApprovalSnapshot(request.approval)) {
      const snapshot = ApprovalSnapshot.parse(request.approval);
      const expectedDigest = hashApprovalRecord(snapshot.record);
      if (snapshot.approvalDigest !== expectedDigest) {
        return deny(
          "SNAPSHOT_TAMPERED",
          `ApprovalSnapshot '${snapshot.snapshotId}' digest mismatch`,
        );
      }
      record = snapshot.record;
    } else {
      record = ApprovalRecord.parse(request.approval);
    }
  } catch (err) {
    return deny(
      "INVALID_APPROVAL",
      `Malformed ApprovalRecord: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  if (
    record.domainOwnershipOnly ||
    record.permissionReference.trim().length === 0
  ) {
    return deny(
      "DOMAIN_OWNERSHIP_INSUFFICIENT",
      "Documented permissionReference is required; domain ownership alone is never sufficient",
    );
  }

  // Re-check live approval registry if provided (guards against mid-queue revocation)
  const liveRecord = request.lookupLiveApproval?.(record.approvalId);
  if (request.lookupLiveApproval && !liveRecord) {
    return deny(
      "MISSING_APPROVAL",
      `Approval '${record.approvalId}' is no longer present in active registry`,
    );
  }
  const effectiveRecord = liveRecord
    ? ApprovalRecord.parse(liveRecord)
    : record;

  if (effectiveRecord.revoked) {
    return deny(
      "REVOKED",
      `Approval '${effectiveRecord.approvalId}' was revoked: ${effectiveRecord.revocationReason ?? "no reason recorded"}`,
    );
  }

  if (effectiveRecord.reviewer.status === "rejected") {
    return deny(
      "REVIEWER_APPROVAL_REQUIRED",
      `Approval '${effectiveRecord.approvalId}' was rejected by senior reviewer`,
    );
  }

  const nowMs =
    request.now instanceof Date
      ? request.now.getTime()
      : request.now !== undefined
        ? Date.parse(request.now)
        : Date.now();
  if (!Number.isFinite(nowMs)) {
    return deny("INVALID_APPROVAL", "Invalid evaluation timestamp");
  }

  if (nowMs < Date.parse(effectiveRecord.issuedAt)) {
    return deny(
      "NOT_YET_VALID",
      `Approval '${effectiveRecord.approvalId}' is not active until ${effectiveRecord.issuedAt}`,
    );
  }
  if (nowMs >= Date.parse(effectiveRecord.expiresAt)) {
    return deny(
      "EXPIRED",
      `Approval '${effectiveRecord.approvalId}' expired at ${effectiveRecord.expiresAt}`,
    );
  }

  if (effectiveRecord.environment !== request.environment) {
    return deny(
      "ENVIRONMENT_MISMATCH",
      `Approval environment '${effectiveRecord.environment}' does not match '${request.environment}'`,
    );
  }

  const urlCheck = parseAndValidateUrl(request.targetUrl, {
    allowedOrigins: effectiveRecord.allowedOrigins,
    ...(effectiveRecord.allowedPaths
      ? { allowedPaths: effectiveRecord.allowedPaths }
      : {}),
  });
  if (!urlCheck.allowed) {
    const isPathIssue = urlCheck.reason.includes("allowedPaths");
    return deny(
      isPathIssue ? "PATH_NOT_APPROVED" : "ORIGIN_NOT_APPROVED",
      urlCheck.reason,
    );
  }

  if (!effectiveRecord.allowedModes.includes(request.requestedMode)) {
    return deny(
      "MODE_NOT_APPROVED",
      `Mode '${request.requestedMode}' is not in approved allowedModes`,
    );
  }

  const method: HttpMethod = request.requestedMethod ?? "GET";
  if (!effectiveRecord.allowedMethods.includes(method)) {
    return deny(
      "METHOD_NOT_APPROVED",
      `HTTP method '${method}' is not in approved allowedMethods`,
    );
  }

  // Authentication never implies approval for intrusive or unapproved testing
  let permittedAccountRef: TestAccountRef | undefined;
  if (request.authenticated || request.requestedTestAccountRef !== undefined) {
    if (!request.requestedTestAccountRef) {
      return deny(
        "ACCOUNT_REF_NOT_APPROVED",
        "Authenticated execution requires an explicit permittedTestAccountRefs entry",
      );
    }
    permittedAccountRef = effectiveRecord.permittedTestAccountRefs.find(
      (entry) => entry.accountRef === request.requestedTestAccountRef,
    );
    if (!permittedAccountRef) {
      return deny(
        "ACCOUNT_REF_NOT_APPROVED",
        `Test account ref '${request.requestedTestAccountRef}' is not permitted by approval '${effectiveRecord.approvalId}'`,
      );
    }
    if (
      permittedAccountRef.allowedOrigins &&
      !permittedAccountRef.allowedOrigins.includes(urlCheck.url.origin)
    ) {
      return deny(
        "ORIGIN_NOT_APPROVED",
        `Test account ref '${request.requestedTestAccountRef}' is not permitted for origin '${urlCheck.url.origin}'`,
      );
    }
  }

  const isHighImpact =
    HIGH_IMPACT_APPROVAL_MODES.has(request.requestedMode) ||
    MUTATING_HTTP_METHODS.has(method);
  const requiresExternalEgress =
    request.requiresExternalEgress ?? request.environment !== "fixture";

  if (isHighImpact && request.deeperScanningEnabled !== true) {
    return deny(
      "DEEPER_SCANNING_DISABLED",
      "High-impact / deeper scanning remains disabled until containment is proven and explicitly enabled",
    );
  }

  if (isHighImpact || requiresExternalEgress) {
    const reviewerModeApproved =
      effectiveRecord.reviewer.status === "approved" &&
      effectiveRecord.reviewer.approvedModes.includes(request.requestedMode);
    const ownerDecision = effectiveRecord.temporaryOwnerApproval;
    const ownerModeApproved =
      request.environment === "staging" &&
      ownerDecision !== undefined &&
      nowMs >= Date.parse(ownerDecision.approvedAt) &&
      nowMs < Date.parse(ownerDecision.expiresAt) &&
      ownerDecision.approvedModes.includes(request.requestedMode);
    if (!reviewerModeApproved && !ownerModeApproved) {
      return deny(
        "REVIEWER_APPROVAL_REQUIRED",
        `Independent review or unexpired v1 staging owner approval is required for mode '${request.requestedMode}'`,
      );
    }
    if (
      requiresExternalEgress &&
      !(
        (reviewerModeApproved && effectiveRecord.reviewer.approvedEgress) ||
        (ownerModeApproved && ownerDecision.approvedEgress)
      )
    ) {
      return deny(
        "EGRESS_APPROVAL_REQUIRED",
        "Written approval for external egress is required for non-fixture targets",
      );
    }
  }

  // Enforce ceiling limits (never permit exceeding approval ceilings)
  const reqLimits = request.requestedLimits;
  if (reqLimits) {
    if (
      reqLimits.maxRequestsPerSecond !== undefined &&
      reqLimits.maxRequestsPerSecond >
        effectiveRecord.limits.maxRequestsPerSecond
    ) {
      return deny(
        "LIMIT_EXCEEDED",
        `Requested rate ${reqLimits.maxRequestsPerSecond} req/s exceeds approval limit ${effectiveRecord.limits.maxRequestsPerSecond}`,
      );
    }
    if (
      reqLimits.maxRequests !== undefined &&
      reqLimits.maxRequests > effectiveRecord.limits.maxRequests
    ) {
      return deny(
        "LIMIT_EXCEEDED",
        `Requested maxRequests ${reqLimits.maxRequests} exceeds approval limit ${effectiveRecord.limits.maxRequests}`,
      );
    }
    if (
      reqLimits.maxDurationMs !== undefined &&
      reqLimits.maxDurationMs > effectiveRecord.limits.maxDurationMs
    ) {
      return deny(
        "LIMIT_EXCEEDED",
        `Requested maxDurationMs ${reqLimits.maxDurationMs} exceeds approval limit ${effectiveRecord.limits.maxDurationMs}`,
      );
    }
  }

  return {
    allowed: true,
    approvalId: effectiveRecord.approvalId,
    record: effectiveRecord,
    enforcedLimits: effectiveRecord.limits,
    ...(permittedAccountRef ? { permittedAccountRef } : {}),
  };
}

/**
 * In-memory registry supporting live revocation checks across scheduling and execution.
 */
export class ApprovalRegistry {
  private readonly records = new Map<string, ApprovalRecord>();

  register(record: ApprovalRecord): ApprovalRecord {
    const validated = ApprovalRecord.parse(record);
    this.records.set(validated.approvalId, deepFreeze(validated));
    return validated;
  }

  get(approvalId: string): ApprovalRecord | undefined {
    return this.records.get(approvalId);
  }

  revoke(
    approvalId: string,
    input: {
      readonly revokedBy: string;
      readonly reason: string;
      readonly revokedAt?: Date;
    },
  ): ApprovalRecord {
    const existing = this.records.get(approvalId);
    if (!existing) {
      throw new Error(`Unknown approvalId '${approvalId}'`);
    }
    const updated = ApprovalRecord.parse({
      ...existing,
      revoked: true,
      revokedBy: input.revokedBy,
      revocationReason: input.reason,
      revokedAt: (input.revokedAt ?? new Date()).toISOString(),
    });
    this.records.set(approvalId, deepFreeze(updated));
    return updated;
  }
}

/**
 * Verifies that default public profiles stay non-intrusive (no active/mutating auditors,
 * no default HAR/trace collection).
 */
export function isPublicProfileNonIntrusive(config: AuditConfig): boolean {
  if (config.profile === "fixture") {
    return true;
  }
  const hasTrace =
    config.evidence.traces !== undefined && config.evidence.traces !== "never";
  const hasHar = config.evidence.har === true;
  return !hasTrace && !hasHar;
}
