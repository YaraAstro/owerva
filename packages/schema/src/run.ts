import { z } from "zod";
import { BrowserName, Viewport } from "./config.js";

export const Sha256Hex = z.string().regex(/^[a-f0-9]{64}$/, {
  message: "Must be a lowercase 64-character hex SHA-256 digest",
});
export type Sha256Hex = z.infer<typeof Sha256Hex>;

export const RunState = z.enum([
  "queued",
  "validating",
  "discovering",
  "running",
  "analyzing",
  "completed",
  "partial",
  "failed",
  "cancelled",
]);
export type RunState = z.infer<typeof RunState>;

export const PlannedWork = z
  .object({
    totalTargets: z.number().int().min(0),
    totalRules: z.number().int().min(0),
    totalChecks: z.number().int().min(0),
  })
  .strict();
export type PlannedWork = z.infer<typeof PlannedWork>;

export const PlannedMatrixEntry = z
  .object({
    workId: z.string().min(1),
    targetId: z.string().min(1),
    browser: BrowserName,
    viewport: Viewport,
    ruleId: z.string().min(1),
    ruleVersion: z.string().min(1),
  })
  .strict();
export type PlannedMatrixEntry = z.infer<typeof PlannedMatrixEntry>;

export const PlannedMatrix = z
  .object({
    browsers: z.array(BrowserName).min(1),
    viewports: z.array(Viewport).min(1),
    targets: z.array(z.string().min(1)).min(1),
    cardinality: z.number().int().min(0),
    locale: z.string().min(1),
    timezoneId: z.string().min(1),
    scale: z.number().positive(),
    fonts: z.array(z.string().min(1)),
    networkConditions: z
      .object({
        offline: z.boolean(),
        mode: z.string().min(1),
      })
      .strict(),
    clockSettings: z
      .object({
        deterministic: z.boolean(),
        fixedTime: z.string().min(1).optional(),
      })
      .strict()
      .optional(),
    entries: z.array(PlannedMatrixEntry),
  })
  .strict();
export type PlannedMatrix = z.infer<typeof PlannedMatrix>;

export const AuditRun = z
  .object({
    runId: z.string().min(1),
    configDigest: Sha256Hex,
    toolVersion: z.string().min(1),
    environmentVersions: z.record(z.string().min(1), z.string().min(1)),
    startedAt: z.string().datetime(),
    finishedAt: z.string().datetime().optional(),
    state: RunState,
    plannedWork: PlannedWork,
    plannedMatrix: PlannedMatrix.optional(),
    approvalSnapshotId: z.string().min(1).optional(),
    approvalDigest: Sha256Hex.optional(),
    resultIds: z.array(z.string().min(1)),
  })
  .strict();
export type AuditRun = z.infer<typeof AuditRun>;
