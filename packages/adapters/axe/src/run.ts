import AxeBuilder from '@axe-core/playwright';
import {
  openApprovedPage,
  type BrowserSessionScope,
  type PlaywrightPage,
} from '@owerva/browser';
import type { Environment, Viewport } from '@owerva/schema';
import {
  normalizeAxeResults,
  type NormalizedAxeOutput,
} from './normalize.js';

export type AxeAnalyzer = (
  page: PlaywrightPage,
  ruleset: readonly string[],
) => Promise<unknown>;

export interface RunAxeAuditOptions {
  readonly runId: string;
  readonly targetUrl: string;
  readonly environment: Environment;
  readonly scope: BrowserSessionScope;
  readonly ruleset?: readonly string[];
  readonly timeoutMs?: number;
  readonly captureScreenshot?: boolean;
  readonly analyzer?: AxeAnalyzer;
  readonly recordEvidence: (input: {
    readonly kind: 'metrics' | 'screenshot';
    readonly mime: string;
    readonly content: Buffer | string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }) => Promise<{ id: string }>;
  readonly signal?: AbortSignal;
}

export type RunAxeAuditResult =
  | {
      readonly outcome: 'completed';
      readonly normalized: NormalizedAxeOutput;
      readonly rawEvidenceId: string;
      readonly screenshotEvidenceId?: string;
      readonly rawResults: unknown;
    }
  | {
      readonly outcome: 'not-tested' | 'scanner-error';
      readonly reason: string;
    };

const DEFAULT_RULESET = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];

const defaultAxeAnalyzer: AxeAnalyzer = async (page, ruleset) => {
  return new AxeBuilder({ page }).withTags([...ruleset]).analyze();
};

/**
 * Executes axe-core inside an approved, constrained Playwright page.
 */
export async function runAxeAudit(
  options: RunAxeAuditOptions,
): Promise<RunAxeAuditResult> {
  const {
    runId,
    targetUrl,
    environment,
    scope,
    ruleset = DEFAULT_RULESET,
    timeoutMs,
    captureScreenshot = false,
    analyzer = defaultAxeAnalyzer,
    recordEvidence,
    signal,
  } = options;

  let rawAxeOutput: unknown;
  const viewport: Viewport = environment.viewport;

  const pageRes = await openApprovedPage(
    {
      url: targetUrl,
      viewport,
      ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      captureScreenshot,
      onPageReady: async (page) => {
        rawAxeOutput = await analyzer(page, ruleset);
      },
    },
    scope,
    signal,
  );

  if (pageRes.outcome !== 'completed') {
    return {
      outcome: pageRes.outcome,
      reason: pageRes.reason,
    };
  }

  if (rawAxeOutput === undefined) {
    return {
      outcome: 'scanner-error',
      reason: 'axe-core analyzer produced no output',
    };
  }

  try {
    const rawEv = await recordEvidence({
      kind: 'metrics',
      mime: 'application/json',
      content: JSON.stringify(rawAxeOutput),
      source: 'axe-core',
      sourceVersion: '1.0.0',
      hint: `axe-${viewport.width}x${viewport.height}`,
    });

    const evidenceIds = [rawEv.id];
    let screenshotEvidenceId: string | undefined;

    if (pageRes.snapshot.screenshot) {
      const shotEv = await recordEvidence({
        kind: 'screenshot',
        mime: 'image/png',
        content: pageRes.snapshot.screenshot,
        source: 'axe-core',
        sourceVersion: '1.0.0',
        hint: `axe-${viewport.width}x${viewport.height}`,
      });
      screenshotEvidenceId = shotEv.id;
      evidenceIds.push(shotEv.id);
    }

    const normalized = normalizeAxeResults({
      runId,
      targetId: targetUrl,
      url: pageRes.snapshot.finalUrl,
      environment,
      evidenceIds,
      raw: rawAxeOutput,
      ruleset,
    });

    return {
      outcome: 'completed',
      normalized,
      rawEvidenceId: rawEv.id,
      ...(screenshotEvidenceId !== undefined ? { screenshotEvidenceId } : {}),
      rawResults: rawAxeOutput,
    };
  } catch (err) {
    return {
      outcome: 'scanner-error',
      reason: `axe-core normalization failed: ${
        err instanceof Error ? err.message : String(err)
      }`,
    };
  }
}
