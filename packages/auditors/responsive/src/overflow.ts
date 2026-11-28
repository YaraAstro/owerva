import type { PageSnapshot } from '@owerva/browser';
import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';

export const OVERFLOW_RULE_ID = 'OWERVA-VISUAL-OVERFLOW';
export const OVERFLOW_RULE_VERSION = '1.0.0';
export const OVERFLOW_TOLERANCE_PX = 2;

export interface RecordResponsiveEvidence {
  (input: {
    readonly kind: 'screenshot' | 'metrics';
    readonly mime: string;
    readonly content: Buffer | string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }): Promise<Evidence>;
}

export interface EvaluateOverflowInput {
  readonly runId: string;
  readonly targetId: string;
  readonly environment: Environment;
  readonly snapshot: PageSnapshot;
  readonly screenshotMode: 'never' | 'on-failure' | 'always';
  readonly recordEvidence: RecordResponsiveEvidence;
  readonly captureScreenshot?: () => Promise<Buffer | undefined>;
  readonly planned?: boolean;
}

export interface EvaluateOverflowOutput {
  readonly result: TestResult;
  readonly coverage: CoverageEntry;
  readonly findings: readonly Finding[];
  readonly artifacts: readonly Evidence[];
}

/**
 * Evaluates horizontal overflow from measured DOM geometry (scrollWidth vs clientWidth).
 * Excludes intentional horizontal scroll containers, drawers, and carousels,
 * and refuses to emit a confirmed finding if evidence capture fails.
 */
export async function evaluateHorizontalOverflow(
  input: EvaluateOverflowInput,
): Promise<EvaluateOverflowOutput> {
  const {
    runId,
    targetId,
    environment,
    snapshot,
    screenshotMode,
    recordEvidence,
    captureScreenshot,
    planned = true,
  } = input;

  const { clientWidth, scrollWidth } = snapshot.viewport;
  const deltaPx = scrollWidth - clientWidth;
  const artifacts: Evidence[] = [];
  const evidenceIds: string[] = [];

  if (deltaPx <= OVERFLOW_TOLERANCE_PX) {
    return {
      result: {
        ruleId: OVERFLOW_RULE_ID,
        ruleVersion: OVERFLOW_RULE_VERSION,
        targetId,
        outcome: 'passed',
        evidenceIds: [],
      },
      coverage: {
        targetId,
        ruleId: OVERFLOW_RULE_ID,
        environment,
        planned,
        outcome: 'passed',
      },
      findings: [],
      artifacts: [],
    };
  }

  const confirmedCandidates = snapshot.overflowCandidates.filter(
    (c) => c.classification === 'confirmed',
  );
  const ambiguousCandidates = snapshot.overflowCandidates.filter(
    (c) => c.classification === 'ambiguous-intentional',
  );

  // If overflow only stems from intentional scroll containers/drawers/carousels,
  // treat as manual-review rather than a confirmed defect.
  if (confirmedCandidates.length === 0 && ambiguousCandidates.length > 0) {
    const reason = `Horizontal overflow (${scrollWidth}px > ${clientWidth}px) attributed to intentional scroll container, drawer, or carousel (${ambiguousCandidates[0]!.selector})`;
    return {
      result: {
        ruleId: OVERFLOW_RULE_ID,
        ruleVersion: OVERFLOW_RULE_VERSION,
        targetId,
        outcome: 'manual-review',
        evidenceIds: [],
        reason,
      },
      coverage: {
        targetId,
        ruleId: OVERFLOW_RULE_ID,
        environment,
        planned,
        outcome: 'manual-review',
        reason,
      },
      findings: [
        {
          observationId: `obs-${runId}-overflow-${environment.viewport.width}x${environment.viewport.height}`,
          ruleId: OVERFLOW_RULE_ID,
          ruleVersion: OVERFLOW_RULE_VERSION,
          targetId,
          location: {
            url: snapshot.finalUrl,
            selector: ambiguousCandidates[0]!.selector,
          },
          environment,
          severity: 'info',
          confidence: 'low',
          verification: 'manual-review',
          lifecycle: 'open',
          evidenceIds: [],
          expected: `Document scrollWidth (${scrollWidth}px) <= clientWidth (${clientWidth}px) + ${OVERFLOW_TOLERANCE_PX}px`,
          actual: `scrollWidth=${scrollWidth}px, clientWidth=${clientWidth}px (${ambiguousCandidates[0]!.reason})`,
          remediation:
            'Verify whether horizontal overflow is intentional for this scrollable container or carousel.',
          manualReviewReason: reason,
        },
      ],
      artifacts: [],
    };
  }

  // Confirmed overflow candidate(s) (or document-level overflow without exclusion)
  const primaryCandidate = confirmedCandidates[0];

  try {
    const metricsEv = await recordEvidence({
      kind: 'metrics',
      mime: 'application/json',
      content: JSON.stringify({
        url: snapshot.finalUrl,
        browser: environment.browser,
        viewport: snapshot.viewport,
        tolerancePx: OVERFLOW_TOLERANCE_PX,
        candidates: snapshot.overflowCandidates,
      }),
      source: 'responsive-auditor',
      sourceVersion: OVERFLOW_RULE_VERSION,
      hint: `overflow-${environment.viewport.width}x${environment.viewport.height}`,
    });
    artifacts.push(metricsEv);
    evidenceIds.push(metricsEv.id);

    if (screenshotMode !== 'never') {
      const shotBuf =
        snapshot.screenshot ?? (captureScreenshot ? await captureScreenshot() : undefined);
      if (!shotBuf) {
        throw new Error('Failed to capture screenshot evidence for overflow defect');
      }
      const shotEv = await recordEvidence({
        kind: 'screenshot',
        mime: 'image/png',
        content: shotBuf,
        source: 'responsive-auditor',
        sourceVersion: OVERFLOW_RULE_VERSION,
        hint: `overflow-${environment.viewport.width}x${environment.viewport.height}`,
      });
      artifacts.push(shotEv);
      evidenceIds.push(shotEv.id);
    }
  } catch (err) {
    // Failure to capture evidence MUST NOT become a confirmed observation
    const reason = `Evidence capture failed for horizontal overflow: ${
      err instanceof Error ? err.message : String(err)
    }`;
    return {
      result: {
        ruleId: OVERFLOW_RULE_ID,
        ruleVersion: OVERFLOW_RULE_VERSION,
        targetId,
        outcome: 'scanner-error',
        evidenceIds,
        reason,
      },
      coverage: {
        targetId,
        ruleId: OVERFLOW_RULE_ID,
        environment,
        planned,
        outcome: 'scanner-error',
        reason,
      },
      findings: [],
      artifacts,
    };
  }

  const actual = primaryCandidate
    ? `scrollWidth ${scrollWidth}px exceeds clientWidth ${clientWidth}px at ${environment.viewport.width}x${environment.viewport.height} (${environment.browser}); element ${primaryCandidate.selector} right=${primaryCandidate.right}px`
    : `scrollWidth ${scrollWidth}px exceeds clientWidth ${clientWidth}px by ${deltaPx}px at ${environment.viewport.width}x${environment.viewport.height} (${environment.browser})`;

  return {
    result: {
      ruleId: OVERFLOW_RULE_ID,
      ruleVersion: OVERFLOW_RULE_VERSION,
      targetId,
      outcome: 'failed',
      evidenceIds,
      reason: actual,
    },
    coverage: {
      targetId,
      ruleId: OVERFLOW_RULE_ID,
      environment,
      planned,
      outcome: 'failed',
      reason: actual,
    },
    findings: [
      {
        observationId: `obs-${runId}-overflow-${environment.viewport.width}x${environment.viewport.height}`,
        ruleId: OVERFLOW_RULE_ID,
        ruleVersion: OVERFLOW_RULE_VERSION,
        targetId,
        location: {
          url: snapshot.finalUrl,
          ...(primaryCandidate ? { selector: primaryCandidate.selector } : {}),
        },
        environment,
        severity: 'high',
        confidence: 'high',
        verification: 'verified',
        lifecycle: 'open',
        evidenceIds,
        expected: `Document scrollWidth <= clientWidth (${clientWidth}px) within ${OVERFLOW_TOLERANCE_PX}px tolerance`,
        actual,
        remediation:
          'Constrain overflowing element widths (e.g. max-width: 100%, box-sizing: border-box) or wrap wide content in an intentional overflow-x container.',
      },
    ],
    artifacts,
  };
}
