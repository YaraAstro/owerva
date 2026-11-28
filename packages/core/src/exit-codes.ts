import type { AuditResult, AuditRun } from '@owerva/schema';

export const EXIT_CODES = {
  SUCCESS: 0,
  POLICY_FAIL: 1,
  INVALID_CONFIG: 2,
  INFRA_OR_INCOMPLETE: 3,
  CANCELLED: 130,
} as const;

export type ExitCode = (typeof EXIT_CODES)[keyof typeof EXIT_CODES];

export interface ExitCodeInput {
  readonly runState: AuditRun['state'];
  readonly invalidConfig?: boolean;
  readonly result: AuditResult;
}

/**
 * Computes CLI exit code using strict precedence:
 * cancel (130) > invalid (2) > incomplete required coverage / infra (3) > fail (1) > success (0).
 */
export function computeExitCode(input: ExitCodeInput): ExitCode {
  if (input.runState === 'cancelled') {
    return EXIT_CODES.CANCELLED;
  }
  if (input.invalidConfig) {
    return EXIT_CODES.INVALID_CONFIG;
  }

  const hasScannerError = input.result.results.some(
    (r) => r.outcome === 'scanner-error',
  );
  const hasIncompleteRequiredCoverage = input.result.coverage.some(
    (c) =>
      c.planned &&
      (c.outcome === 'not-tested' || c.outcome === 'scanner-error'),
  );

  if (
    input.runState === 'failed' ||
    input.runState === 'partial' ||
    hasScannerError ||
    hasIncompleteRequiredCoverage
  ) {
    return EXIT_CODES.INFRA_OR_INCOMPLETE;
  }

  const hasFailure =
    input.result.findings.length > 0 ||
    input.result.results.some((r) => r.outcome === 'failed');
  if (hasFailure) {
    return EXIT_CODES.POLICY_FAIL;
  }

  return EXIT_CODES.SUCCESS;
}
