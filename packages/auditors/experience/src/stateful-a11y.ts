import {
  analyzeExistingPageWithAxe,
  type AxeAnalyzer,
  type RunAxeAuditResult,
} from '@owerva/adapter-axe';
import type { PlaywrightPage } from '@owerva/browser';
import type { Environment, Finding, JourneyLocator } from '@owerva/schema';

export const EXPERIENCE_RULE_VERSION = '1.0.0';
export const RULE_JOURNEY_STEP = 'OWERVA-EXP-JOURNEY';
export const RULE_STATEFUL_A11Y = 'OWERVA-EXP-STATEFUL-A11Y';
export const RULE_SR_MANUAL_CHECKLIST = 'OWERVA-EXP-SCREENREADER-CHECKLIST';

export function resolvePlaywrightLocator(
  page: PlaywrightPage,
  locator: JourneyLocator,
) {
  if ('role' in locator) {
    return page.getByRole(
      locator.role as Parameters<PlaywrightPage['getByRole']>[0],
      {
        ...(locator.name !== undefined ? { name: locator.name } : {}),
        ...(locator.exact !== undefined ? { exact: locator.exact } : {}),
      },
    );
  }
  if ('testId' in locator) {
    return page.getByTestId(locator.testId);
  }
  if ('label' in locator) {
    return page.getByLabel(locator.label);
  }
  return page.getByText(locator.text, {
    ...(locator.exact !== undefined ? { exact: locator.exact } : {}),
  });
}

export async function runStatefulAxeCheck(input: {
  readonly runId: string;
  readonly targetId: string;
  readonly page: PlaywrightPage;
  readonly environment: Environment;
  readonly captureScreenshot?: boolean;
  readonly analyzer?: AxeAnalyzer;
  readonly recordEvidence: (ev: {
    readonly kind: 'metrics' | 'screenshot';
    readonly mime: string;
    readonly content: Buffer | string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }) => Promise<{ id: string }>;
}): Promise<RunAxeAuditResult> {
  return analyzeExistingPageWithAxe({
    runId: input.runId,
    targetId: input.targetId,
    page: input.page,
    environment: input.environment,
    ...(input.captureScreenshot !== undefined
      ? { captureScreenshot: input.captureScreenshot }
      : {}),
    ...(input.analyzer !== undefined ? { analyzer: input.analyzer } : {}),
    recordEvidence: input.recordEvidence,
  });
}

/**
 * Generates a structured manual screen-reader review checklist finding.
 * Never infers full accessibility from a single initial page check.
 */
export function buildManualScreenReaderChecklist(input: {
  readonly runId: string;
  readonly journeyId: string;
  readonly targetId: string;
  readonly url: string;
  readonly environment: Environment;
  readonly statesTested: readonly string[];
}): Finding {
  const statesSummary =
    input.statesTested.length > 0
      ? input.statesTested.join(', ')
      : 'initial state only';
  return {
    observationId: `obs-${input.runId}-sr-checklist-${input.journeyId}`,
    ruleId: RULE_SR_MANUAL_CHECKLIST,
    ruleVersion: EXPERIENCE_RULE_VERSION,
    targetId: input.targetId,
    location: { url: input.url },
    environment: input.environment,
    severity: 'info',
    confidence: 'low',
    verification: 'manual-review',
    lifecycle: 'open',
    evidenceIds: [],
    expected:
      'Interactive controls, dialog focus traps, Escape dismissal, focus restoration, and live-region validation messages are announced accurately by screen readers.',
    actual: `Automated stateful checks covered [${statesSummary}], which do not replace manual screen-reader verification or imply full accessibility from a single initial check.`,
    remediation:
      'Verify with NVDA/JAWS/VoiceOver: (1) dialog role/title announcement on open, (2) Escape key dismissal and focus restoration to trigger, (3) aria-invalid and role=alert validation announcements.',
    manualReviewReason:
      'Manual screen-reader verification required for dynamic focus, dialog announcements, and live-region updates.',
  };
}
