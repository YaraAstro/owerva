import { z } from 'zod';

export const RunStage = z.enum([
  'init',
  'discover',
  'audit',
  'evidence',
  'report',
  'finalize',
]);
export type RunStage = z.infer<typeof RunStage>;

export const RunEvent = z
  .object({
    runId: z.string().min(1),
    seq: z.number().int().min(0),
    timestamp: z.string().datetime(),
    stage: RunStage,
    message: z.string().min(1),
  })
  .strict();
export type RunEvent = z.infer<typeof RunEvent>;
