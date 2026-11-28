import { z } from 'zod';

export const Sha256Hex = z.string().regex(/^[a-f0-9]{64}$/, {
  message: 'Must be a lowercase 64-character hex SHA-256 digest',
});
export type Sha256Hex = z.infer<typeof Sha256Hex>;

export const RunState = z.enum([
  'queued',
  'validating',
  'discovering',
  'running',
  'analyzing',
  'completed',
  'partial',
  'failed',
  'cancelled',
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
    resultIds: z.array(z.string().min(1)),
  })
  .strict();
export type AuditRun = z.infer<typeof AuditRun>;
