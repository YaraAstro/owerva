import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';

export const DISC_RULE_VERSION = '1.0.0';
export const RULE_TITLE = 'OWERVA-DISC-TITLE';

export interface EvaluateTitleInput {
  readonly runId: string;
  readonly targetId: string;
  readonly url: string;
  readonly title: string;
  readonly environment: Environment;
  readonly evidenceIds: readonly string[];
  readonly planned?: boolean;
}

export interface DiscoverabilityEvaluationOutput {
  readonly results: readonly TestResult[];
  readonly coverage: readonly CoverageEntry[];
  readonly findings: readonly Finding[];
  readonly artifacts: readonly Evidence[];
}

/**
 * Checks whether the observed HTML document has a non-empty <title>.
 * Does not claim search ranking outcomes.
 */
export function evaluateDocumentTitle(
  input: EvaluateTitleInput,
): DiscoverabilityEvaluationOutput {
  const {
    runId,
    targetId,
    url,
    title,
    environment,
    evidenceIds,
    planned = true,
  } = input;

  const trimmed = title.trim();
  if (trimmed.length > 0) {
    return {
      results: [
        {
          ruleId: RULE_TITLE,
          ruleVersion: DISC_RULE_VERSION,
          targetId,
          outcome: 'passed',
          evidenceIds: [...evidenceIds],
        },
      ],
      coverage: [
        {
          targetId,
          ruleId: RULE_TITLE,
          environment,
          planned,
          outcome: 'passed',
        },
      ],
      findings: [],
      artifacts: [],
    };
  }

  const reason = 'Document <title> is missing or empty';
  return {
    results: [
      {
        ruleId: RULE_TITLE,
        ruleVersion: DISC_RULE_VERSION,
        targetId,
        outcome: 'failed',
        evidenceIds: [...evidenceIds],
        reason,
      },
    ],
    coverage: [
      {
        targetId,
        ruleId: RULE_TITLE,
        environment,
        planned,
        outcome: 'failed',
        reason,
      },
    ],
    findings: [
      {
        observationId: `obs-${runId}-disc-title`,
        ruleId: RULE_TITLE,
        ruleVersion: DISC_RULE_VERSION,
        targetId,
        location: { url },
        environment,
        severity: 'medium',
        confidence: 'high',
        verification: evidenceIds.length > 0 ? 'verified' : 'unverified',
        lifecycle: 'open',
        evidenceIds: [...evidenceIds],
        expected: 'Non-empty descriptive <title> element in document head',
        actual: reason,
        remediation:
          'Add a concise, descriptive <title> element to the document <head>.',
      },
    ],
    artifacts: [],
  };
}
