import type { Environment, Finding } from '@owerva/schema';
import {
  DISC_RULE_VERSION,
  type DiscoverabilityEvaluationOutput,
} from './title.js';

export const RULE_BROKEN_LINKS = 'OWERVA-DISC-BROKEN-LINKS';

export interface ObservedCrawlLinkEntry {
  readonly url: string;
  readonly normalizedUrl?: string;
  readonly disposition:
    | 'discovered'
    | 'tested'
    | 'excluded'
    | 'budget-skipped'
    | 'auth-required'
    | 'error';
  readonly statusCode?: number;
  readonly discoveredFrom?: string;
}

export interface EvaluateBrokenLinksInput {
  readonly runId: string;
  readonly targetId: string;
  readonly entries: readonly ObservedCrawlLinkEntry[];
  readonly environment: Environment;
  readonly evidenceIds: readonly string[];
  readonly planned?: boolean;
}

/**
 * Evaluates known same-scope broken links (HTTP >= 400) from bounded crawler observations.
 * Never fetches off-scope URLs to prove they are broken.
 */
export function evaluateBrokenLinks(
  input: EvaluateBrokenLinksInput,
): DiscoverabilityEvaluationOutput {
  const {
    runId,
    targetId,
    entries,
    environment,
    evidenceIds,
    planned = true,
  } = input;

  const broken = entries.filter(
    (e) =>
      e.disposition === 'tested' &&
      e.statusCode !== undefined &&
      e.statusCode >= 400,
  );

  if (broken.length === 0) {
    return {
      results: [
        {
          ruleId: RULE_BROKEN_LINKS,
          ruleVersion: DISC_RULE_VERSION,
          targetId,
          outcome: 'passed',
          evidenceIds: [...evidenceIds],
        },
      ],
      coverage: [
        {
          targetId,
          ruleId: RULE_BROKEN_LINKS,
          environment,
          planned,
          outcome: 'passed',
        },
      ],
      findings: [],
      artifacts: [],
    };
  }

  const findings: Finding[] = broken.map((entry, idx) => {
    const linkUrl = entry.normalizedUrl ?? entry.url;
    const fromSuffix = entry.discoveredFrom
      ? ` (linked from ${entry.discoveredFrom})`
      : '';
    return {
      observationId: `obs-${runId}-broken-link-${idx + 1}`,
      ruleId: RULE_BROKEN_LINKS,
      ruleVersion: DISC_RULE_VERSION,
      targetId: linkUrl,
      location: { url: linkUrl },
      environment,
      severity: entry.statusCode === 404 ? 'medium' : 'high',
      confidence: 'high',
      verification: evidenceIds.length > 0 ? 'verified' : 'unverified',
      lifecycle: 'open',
      evidenceIds: [...evidenceIds],
      expected: 'Same-scope crawled route returns HTTP 2xx/3xx',
      actual: `Observed HTTP ${entry.statusCode} for ${linkUrl}${fromSuffix}`,
      remediation:
        'Fix or remove the broken internal link, or restore the missing route.',
    };
  });

  const reason = `Observed ${broken.length} same-scope broken link(s) returning HTTP >= 400`;
  return {
    results: [
      {
        ruleId: RULE_BROKEN_LINKS,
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
        ruleId: RULE_BROKEN_LINKS,
        environment,
        planned,
        outcome: 'failed',
        reason,
      },
    ],
    findings,
    artifacts: [],
  };
}
