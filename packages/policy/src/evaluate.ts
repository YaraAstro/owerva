import { z } from 'zod';
import {
  computeFindingFingerprint,
  type ComparisonReport,
  type SuppressionEntry,
} from '@owerva/findings';
import {
  Severity,
  type AuditResult,
  type AuditRun,
  type Finding,
} from '@owerva/schema';

export const POLICY_VERSION = 1 as const;

export const SuppressionRuleSchema = z
  .object({
    fingerprint: z.string().min(1),
    reason: z.string().min(1),
    expiresAt: z.string().datetime().optional(),
  })
  .strict();

export const PolicyThresholdConfigSchema = z
  .object({
    version: z.literal(POLICY_VERSION),
    failOnSeverities: z
      .array(Severity)
      .default(['critical', 'high', 'medium', 'low']),
    maxNewHighOrCritical: z.number().int().min(0).optional(),
    suppressions: z.array(SuppressionRuleSchema).default([]),
  })
  .strict();

export type PolicyThresholdConfig = z.infer<typeof PolicyThresholdConfigSchema>;

export type PolicyOutcome = 'pass' | 'fail' | 'inconclusive';

export interface EvaluatePolicyInput {
  readonly result: AuditResult;
  readonly runState?: AuditRun['state'];
  readonly comparison?: ComparisonReport;
  readonly policyConfig?: PolicyThresholdConfig;
  readonly now?: Date;
}

export interface PolicyEvaluationReport {
  readonly outcome: PolicyOutcome;
  readonly exitCode: 0 | 1 | 3 | 130;
  readonly reasons: readonly string[];
  readonly activeFindings: readonly Finding[];
  readonly suppressedFindings: readonly Finding[];
  readonly expiredSuppressions: readonly SuppressionEntry[];
}

function isScopeFailureRule(ruleId: string): boolean {
  return ruleId.startsWith('scope.') || ruleId.startsWith('navigation.scope');
}

/**
 * Evaluates an AuditResult (and optional ComparisonReport) against versioned policy thresholds.
 * Required untested/error coverage or incomplete run state yields 'inconclusive' (exit code 3).
 */
export function evaluatePolicy(
  input: EvaluatePolicyInput,
): PolicyEvaluationReport {
  const {
    result,
    runState = 'completed',
    comparison,
    policyConfig = PolicyThresholdConfigSchema.parse({ version: 1 }),
    now = new Date(),
  } = input;

  const nowMs = now.getTime();
  const reasons: string[] = [];
  const activeSuppressions = new Map<string, SuppressionEntry>();
  const expiredSuppressions: SuppressionEntry[] = [];

  for (const sup of policyConfig.suppressions) {
    if (sup.expiresAt) {
      const expMs = Date.parse(sup.expiresAt);
      if (!Number.isFinite(expMs) || expMs <= nowMs) {
        expiredSuppressions.push(sup);
        continue;
      }
    }
    activeSuppressions.set(sup.fingerprint, sup);
  }

  const activeFindings: Finding[] = [];
  const suppressedFindings: Finding[] = [];

  for (const finding of result.findings) {
    const fp = computeFindingFingerprint(finding);
    const sup = activeSuppressions.get(fp);
    if (sup && !isScopeFailureRule(finding.ruleId)) {
      suppressedFindings.push(finding);
    } else {
      activeFindings.push(finding);
    }
  }

  // 1. Check cancellation / incomplete / error coverage first -> inconclusive
  if (runState === 'cancelled') {
    return {
      outcome: 'inconclusive',
      exitCode: 130,
      reasons: ['Audit run was cancelled'],
      activeFindings,
      suppressedFindings,
      expiredSuppressions,
    };
  }

  const hasScannerError = result.results.some(
    (r) => r.outcome === 'scanner-error',
  );
  const incompleteRequired = result.coverage.filter(
    (c) =>
      c.planned &&
      (c.outcome === 'not-tested' || c.outcome === 'scanner-error'),
  );

  if (
    runState === 'failed' ||
    runState === 'partial' ||
    hasScannerError ||
    incompleteRequired.length > 0
  ) {
    if (runState === 'failed' || runState === 'partial') {
      reasons.push(`Run finished with incomplete state '${runState}'`);
    }
    if (hasScannerError) {
      reasons.push('One or more rules reported scanner-error');
    }
    if (incompleteRequired.length > 0) {
      reasons.push(
        `${incompleteRequired.length} required planned coverage check(s) were not-tested or errored`,
      );
    }
    return {
      outcome: 'inconclusive',
      exitCode: 3,
      reasons,
      activeFindings,
      suppressedFindings,
      expiredSuppressions,
    };
  }

  if (comparison && !comparison.comparable) {
    return {
      outcome: 'inconclusive',
      exitCode: 3,
      reasons: [...comparison.incomparabilityReasons],
      activeFindings,
      suppressedFindings,
      expiredSuppressions,
    };
  }

  // 2. Check failure thresholds
  const failSeverities = new Set(policyConfig.failOnSeverities);
  const failingBySeverity = activeFindings.filter(
    (f) => f.verification !== 'manual-review' && failSeverities.has(f.severity),
  );

  if (failingBySeverity.length > 0) {
    reasons.push(
      `${failingBySeverity.length} active finding(s) matched failing severities (${Array.from(failSeverities).join(', ')})`,
    );
  }

  if (
    policyConfig.maxNewHighOrCritical !== undefined &&
    comparison !== undefined
  ) {
    const newHighOrCritical = comparison.items.filter(
      (item) =>
        (item.category === 'new' || item.category === 'worsened') &&
        item.latest !== undefined &&
        (item.latest.severity === 'high' || item.latest.severity === 'critical'),
    ).length;

    if (newHighOrCritical > policyConfig.maxNewHighOrCritical) {
      reasons.push(
        `New/worsened high-or-critical findings (${newHighOrCritical}) exceed threshold (${policyConfig.maxNewHighOrCritical})`,
      );
    }
  }

  if (reasons.length > 0) {
    return {
      outcome: 'fail',
      exitCode: 1,
      reasons,
      activeFindings,
      suppressedFindings,
      expiredSuppressions,
    };
  }

  return {
    outcome: 'pass',
    exitCode: 0,
    reasons: ['All required checks completed within policy thresholds'],
    activeFindings,
    suppressedFindings,
    expiredSuppressions,
  };
}
