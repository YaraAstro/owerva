import { z } from 'zod';
import { Environment } from './config.js';
import { Evidence } from './evidence.js';
import { Finding } from './finding.js';

export const Outcome = z.enum([
  'passed',
  'failed',
  'manual-review',
  'not-tested',
  'scanner-error',
]);
export type Outcome = z.infer<typeof Outcome>;

const NON_EXECUTED_OR_ERROR_OUTCOMES = new Set<Outcome>([
  'manual-review',
  'not-tested',
  'scanner-error',
]);

function requiresReason(outcome: Outcome): boolean {
  return NON_EXECUTED_OR_ERROR_OUTCOMES.has(outcome);
}

export const TestResult = z
  .object({
    ruleId: z.string().min(1),
    ruleVersion: z.string().min(1),
    targetId: z.string().min(1),
    outcome: Outcome,
    evidenceIds: z.array(z.string()),
    reason: z.string().optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (
      requiresReason(val.outcome) &&
      (val.reason === undefined || val.reason.trim().length === 0)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['reason'],
        message: `Outcome '${val.outcome}' requires a non-empty reason`,
      });
    }
  });
export type TestResult = z.infer<typeof TestResult>;

export const CoverageEntry = z
  .object({
    targetId: z.string().min(1),
    ruleId: z.string().min(1),
    environment: Environment,
    planned: z.boolean(),
    outcome: Outcome,
    reason: z.string().optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    if (
      requiresReason(val.outcome) &&
      (val.reason === undefined || val.reason.trim().length === 0)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['reason'],
        message: `Coverage outcome '${val.outcome}' requires a non-empty reason`,
      });
    }
  });
export type CoverageEntry = z.infer<typeof CoverageEntry>;

export const AuditResult = z
  .object({
    runId: z.string().min(1),
    results: z.array(TestResult),
    findings: z.array(Finding),
    coverage: z.array(CoverageEntry),
    artifacts: z.array(Evidence),
  })
  .strict();
export type AuditResult = z.infer<typeof AuditResult>;
