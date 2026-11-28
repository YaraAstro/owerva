import { z } from 'zod';
import { Environment } from './config.js';

export const Severity = z.enum(['critical', 'high', 'medium', 'low', 'info']);
export type Severity = z.infer<typeof Severity>;

export const Confidence = z.enum(['high', 'medium', 'low']);
export type Confidence = z.infer<typeof Confidence>;

export const VerificationStatus = z.enum([
  'verified',
  'unverified',
  'manual-review',
]);
export type VerificationStatus = z.infer<typeof VerificationStatus>;

export const IssueLifecycle = z.enum([
  'open',
  'acknowledged',
  'resolved',
  'suppressed',
]);
export type IssueLifecycle = z.infer<typeof IssueLifecycle>;

export const FindingLocation = z
  .object({
    url: z.string().min(1),
    selector: z.string().min(1).optional(),
    line: z.number().int().min(1).optional(),
    column: z.number().int().min(1).optional(),
  })
  .strict();
export type FindingLocation = z.infer<typeof FindingLocation>;

export const Finding = z
  .object({
    observationId: z.string().min(1),
    ruleId: z.string().min(1),
    ruleVersion: z.string().min(1),
    targetId: z.string().min(1),
    location: FindingLocation,
    environment: Environment,
    severity: Severity,
    confidence: Confidence,
    verification: VerificationStatus,
    lifecycle: IssueLifecycle,
    evidenceIds: z.array(z.string().min(1)),
    expected: z.string().min(1),
    actual: z.string().min(1),
    remediation: z.string().min(1),
    manualReviewReason: z.string().min(1).optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    const hasEvidence = val.evidenceIds.length > 0;
    const hasManualReviewReason =
      val.verification === 'manual-review' &&
      val.manualReviewReason !== undefined &&
      val.manualReviewReason.trim().length > 0;

    if (!hasEvidence && !hasManualReviewReason) {
      ctx.addIssue({
        code: 'custom',
        path: ['evidenceIds'],
        message:
          'Finding must include at least one evidenceId or set verification="manual-review" with a non-empty manualReviewReason',
      });
    }
  });
export type Finding = z.infer<typeof Finding>;
