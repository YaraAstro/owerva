import { z } from "zod";
import { ApprovalMode, ApprovalSnapshot } from "./approval.js";
import { AuditConfig } from "./config.js";
import { AuditResult } from "./result.js";

export const WorkerType = z.enum(["browser", "security", "source"]);
export type WorkerType = z.infer<typeof WorkerType>;

export const WorkerResourceCeilings = z
  .object({
    cpus: z.number().positive().max(16),
    memoryMb: z.number().int().min(64).max(16_384),
    pidsLimit: z.number().int().min(16).max(4_096),
    timeoutMs: z.number().int().min(100).max(86_400_000),
    scratchLimitMb: z.number().int().min(16).max(8_192),
  })
  .strict();
export type WorkerResourceCeilings = z.infer<typeof WorkerResourceCeilings>;

export const SourceTargetSpec = z
  .object({
    snapshotPath: z.string().min(1),
    revision: z.string().min(1),
    allowedExtensions: z.array(z.string().min(1)).min(1),
    maxBytes: z.number().int().min(1).max(1_073_741_824),
    allowBuildScripts: z.literal(false),
  })
  .strict();
export type SourceTargetSpec = z.infer<typeof SourceTargetSpec>;

export const WorkerJobPayload = z
  .object({
    jobId: z.string().min(1),
    runId: z.string().min(1),
    workerType: WorkerType,
    config: AuditConfig,
    approvalSnapshot: ApprovalSnapshot,
    requestedMode: ApprovalMode,
    requestedTestAccountRef: z.string().min(1).optional(),
    sourceTarget: SourceTargetSpec.optional(),
    ceilings: WorkerResourceCeilings,
    deeperScanningEnabled: z.boolean().optional(),
    allowAuthenticatedCapture: z.boolean().optional(),
    requiresExternalEgress: z.boolean().optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.workerType === "source" && !val.sourceTarget) {
      ctx.addIssue({
        code: "custom",
        path: ["sourceTarget"],
        message: "Source worker jobs require a sourceTarget specification",
      });
    }
  });
export type WorkerJobPayload = z.infer<typeof WorkerJobPayload>;

export const WorkerHeartbeatState = z.enum([
  "starting",
  "running",
  "cancelling",
  "cleaning-up",
]);
export type WorkerHeartbeatState = z.infer<typeof WorkerHeartbeatState>;

export const WorkerHeartbeat = z
  .object({
    jobId: z.string().min(1),
    runId: z.string().min(1),
    workerType: WorkerType,
    seq: z.number().int().min(0),
    timestamp: z.string().datetime(),
    state: WorkerHeartbeatState,
    memoryRssBytes: z.number().int().min(0),
  })
  .strict();
export type WorkerHeartbeat = z.infer<typeof WorkerHeartbeat>;

export const WorkerOutcomeStatus = z.enum([
  "completed",
  "cancelled",
  "failed",
  "denied",
]);
export type WorkerOutcomeStatus = z.infer<typeof WorkerOutcomeStatus>;

export const WorkerResultEnvelope = z
  .object({
    jobId: z.string().min(1),
    runId: z.string().min(1),
    workerType: WorkerType,
    status: WorkerOutcomeStatus,
    result: AuditResult.optional(),
    errorReason: z.string().min(1).optional(),
    cleanupCompleted: z.boolean(),
    finishedAt: z.string().datetime(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (val.status === "completed" && !val.result) {
      ctx.addIssue({
        code: "custom",
        path: ["result"],
        message: "WorkerResultEnvelope with status 'completed' requires result",
      });
    }
    if (val.status !== "completed" && !val.errorReason) {
      ctx.addIssue({
        code: "custom",
        path: ["errorReason"],
        message: `WorkerResultEnvelope with status '${val.status}' requires errorReason`,
      });
    }
  });
export type WorkerResultEnvelope = z.infer<typeof WorkerResultEnvelope>;
