import { z } from "zod";
import { AuditMode, OriginUrl, PathPrefix } from "./config.js";
import { Sha256Hex } from "./run.js";

export const HttpMethod = z.enum([
  "GET",
  "HEAD",
  "OPTIONS",
  "POST",
  "PUT",
  "PATCH",
  "DELETE",
]);
export type HttpMethod = z.infer<typeof HttpMethod>;

export const ApprovalMode = z.enum([
  "passive",
  "authenticated-read",
  "authenticated-write",
  "active-scan",
  "source-scan",
]);
export type ApprovalMode = z.infer<typeof ApprovalMode>;

export const PermissionBasis = z.enum([
  "written-authorization",
  "change-ticket",
  "signed-sow",
  "lab-fixture-policy",
]);
export type PermissionBasis = z.infer<typeof PermissionBasis>;

/**
 * Safe credential reference identifier (never an inline secret or token value).
 */
export const CredentialRef = z
  .string()
  .regex(/^[a-z0-9][a-z0-9._:/-]{2,127}$/, {
    message:
      "credentialRef must be an opaque reference identifier (no whitespace, =, or raw secret material)",
  });
export type CredentialRef = z.infer<typeof CredentialRef>;

export const TestAccountRef = z
  .object({
    accountRef: z.string().min(1),
    role: z.string().min(1),
    credentialRef: CredentialRef,
    maxTtlSeconds: z.number().int().min(1).max(86_400),
    allowedOrigins: z.array(OriginUrl).min(1).optional(),
  })
  .strict();
export type TestAccountRef = z.infer<typeof TestAccountRef>;

export const ApprovalLimits = z
  .object({
    maxRequestsPerSecond: z.number().positive().max(1_000),
    maxRequests: z.number().int().min(1).max(100_000),
    maxDurationMs: z.number().int().min(1).max(86_400_000),
    maxPages: z.number().int().min(1).max(10_000).optional(),
    maxBytes: z.number().int().min(1).max(1_073_741_824).optional(),
  })
  .strict();
export type ApprovalLimits = z.infer<typeof ApprovalLimits>;

export const ReviewerStatus = z.enum(["pending", "approved", "rejected"]);
export type ReviewerStatus = z.infer<typeof ReviewerStatus>;

export const ReviewerDecision = z
  .object({
    reviewerId: z.string().min(1),
    status: ReviewerStatus,
    reviewedAt: z.string().datetime().optional(),
    writtenApprovalRef: z.string().min(1).optional(),
    approvedModes: z.array(ApprovalMode),
    approvedEgress: z.boolean(),
    notes: z.string().min(1).optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.status === "approved") {
      if (!val.reviewedAt) {
        ctx.addIssue({
          code: "custom",
          path: ["reviewedAt"],
          message: "Approved reviewer decision requires reviewedAt timestamp",
        });
      }
      if (
        !val.writtenApprovalRef ||
        val.writtenApprovalRef.trim().length === 0
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["writtenApprovalRef"],
          message: "Approved reviewer decision requires writtenApprovalRef",
        });
      }
    }
  });
export type ReviewerDecision = z.infer<typeof ReviewerDecision>;

/** Explicit, short-lived owner acceptance for v1 staging verification. */
export const TemporaryOwnerApproval = z
  .object({
    ownerId: z.string().min(1),
    writtenApprovalRef: z.string().min(1),
    approvedAt: z.string().datetime(),
    expiresAt: z.string().datetime(),
    approvedModes: z.array(ApprovalMode).min(1),
    approvedEgress: z.boolean(),
    reason: z.string().min(1),
  })
  .strict()
  .superRefine((val, ctx) => {
    const duration = Date.parse(val.expiresAt) - Date.parse(val.approvedAt);
    if (duration <= 0 || duration > 30 * 24 * 60 * 60 * 1000) {
      ctx.addIssue({
        code: "custom",
        path: ["expiresAt"],
        message: "Temporary owner approval must expire within 30 days",
      });
    }
  });
export type TemporaryOwnerApproval = z.infer<typeof TemporaryOwnerApproval>;

/**
 * Explicit authorization record governing high-impact, authenticated,
 * or non-fixture inspection runs.
 * Domain ownership alone is explicitly disallowed (`domainOwnershipOnly: false`).
 */
export const ApprovalRecord = z
  .object({
    approvalId: z.string().min(1),
    project: z.string().min(1),
    operator: z.string().min(1),
    permissionReference: z.string().min(1),
    permissionBasis: PermissionBasis,
    domainOwnershipOnly: z.literal(false),
    environment: AuditMode,
    allowedOrigins: z.array(OriginUrl).min(1),
    allowedPaths: z.array(PathPrefix).min(1).optional(),
    allowedModes: z.array(ApprovalMode).min(1),
    allowedMethods: z.array(HttpMethod).min(1),
    limits: ApprovalLimits,
    permittedTestAccountRefs: z.array(TestAccountRef),
    issuedAt: z.string().datetime(),
    expiresAt: z.string().datetime(),
    revoked: z.boolean(),
    revokedAt: z.string().datetime().optional(),
    revokedBy: z.string().min(1).optional(),
    revocationReason: z.string().min(1).optional(),
    reviewer: ReviewerDecision,
    temporaryOwnerApproval: TemporaryOwnerApproval.optional(),
    notes: z.string().min(1).optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (Date.parse(val.expiresAt) <= Date.parse(val.issuedAt)) {
      ctx.addIssue({
        code: "custom",
        path: ["expiresAt"],
        message: "Approval expiresAt must be strictly after issuedAt",
      });
    }
    if (val.revoked) {
      if (!val.revokedAt) {
        ctx.addIssue({
          code: "custom",
          path: ["revokedAt"],
          message: "Revoked approval requires revokedAt timestamp",
        });
      }
      if (!val.revocationReason || val.revocationReason.trim().length === 0) {
        ctx.addIssue({
          code: "custom",
          path: ["revocationReason"],
          message: "Revoked approval requires revocationReason",
        });
      }
    }
    if (val.temporaryOwnerApproval) {
      if (val.environment !== "staging") {
        ctx.addIssue({
          code: "custom",
          path: ["temporaryOwnerApproval"],
          message: "Temporary owner approval is staging-only",
        });
      }
      if (val.permissionBasis === "lab-fixture-policy") {
        ctx.addIssue({
          code: "custom",
          path: ["permissionBasis"],
          message:
            "Staging owner approval requires written authorization, a change ticket, or a signed SOW",
        });
      }
      if (
        Date.parse(val.temporaryOwnerApproval.expiresAt) >
        Date.parse(val.expiresAt)
      ) {
        ctx.addIssue({
          code: "custom",
          path: ["temporaryOwnerApproval", "expiresAt"],
          message:
            "Temporary owner approval cannot outlive the approval record",
        });
      }
      for (const mode of val.temporaryOwnerApproval.approvedModes) {
        if (!val.allowedModes.includes(mode)) {
          ctx.addIssue({
            code: "custom",
            path: ["temporaryOwnerApproval", "approvedModes"],
            message: `Owner-approved mode '${mode}' is outside allowedModes`,
          });
        }
      }
    }
  });
export type ApprovalRecord = z.infer<typeof ApprovalRecord>;

/**
 * Immutable per-job snapshot captured at scheduling/dispatch time.
 */
export const ApprovalSnapshot = z
  .object({
    snapshotId: z.string().min(1),
    jobId: z.string().min(1),
    runId: z.string().min(1),
    capturedAt: z.string().datetime(),
    approvalDigest: Sha256Hex,
    record: ApprovalRecord,
    immutable: z.literal(true),
  })
  .strict();
export type ApprovalSnapshot = z.infer<typeof ApprovalSnapshot>;
