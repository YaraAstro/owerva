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
