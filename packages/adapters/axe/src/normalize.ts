import { z } from 'zod';
import type {
  CoverageEntry,
  Environment,
  Finding,
  Severity,
  TestResult,
} from '@owerva/schema';

export const AXE_ADAPTER_VERSION = '1.0.0';

const AxeNodeSchema = z
  .object({
    target: z.array(z.union([z.string(), z.array(z.string())])).optional(),
    html: z.string().optional(),
    failureSummary: z.string().optional(),
  })
  .passthrough();

const AxeRuleEntrySchema = z
  .object({
    id: z.string().min(1),
    impact: z.enum(['minor', 'moderate', 'serious', 'critical']).nullable().optional(),
    tags: z.array(z.string()).optional(),
    description: z.string().optional(),
    help: z.string().optional(),
    helpUrl: z.string().optional(),
    nodes: z.array(AxeNodeSchema).default([]),
  })
  .passthrough();

export const RawAxeResultsSchema = z
  .object({
    url: z.string().optional(),
    testEngine: z
      .object({
        name: z.string().optional(),
        version: z.string().min(1),
      })
      .passthrough(),
    violations: z.array(AxeRuleEntrySchema),
    incomplete: z.array(AxeRuleEntrySchema),
    inapplicable: z.array(AxeRuleEntrySchema),
    passes: z.array(AxeRuleEntrySchema),
  })
  .passthrough();

export type RawAxeResults = z.infer<typeof RawAxeResultsSchema>;

export interface NormalizeAxeInput {
  readonly runId: string;
  readonly targetId: string;
  readonly url: string;
  readonly environment: Environment;
  readonly evidenceIds: readonly string[];
  readonly raw: unknown;
  readonly ruleset?: readonly string[];
  readonly planned?: boolean;
}

export interface NormalizedAxeOutput {
  readonly axeVersion: string;
  readonly ruleset: readonly string[];
  readonly results: readonly TestResult[];
  readonly findings: readonly Finding[];
  readonly coverage: readonly CoverageEntry[];
  readonly summaryNote: string;
}

function mapImpactToSeverity(
  impact: 'minor' | 'moderate' | 'serious' | 'critical' | null | undefined,
): Severity {
  switch (impact) {
    case 'critical':
    case 'serious':
      return 'high';
    case 'moderate':
      return 'medium';
    case 'minor':
    default:
      return 'low';
  }
}

function formatNodeSelector(
  target: readonly (string | string[])[] | undefined,
): string | undefined {
  if (!target || target.length === 0) return undefined;
  const flat = target.map((item) =>
    Array.isArray(item) ? item.join(' ') : item,
  );
  const joined = flat.join(', ').trim();
  return joined.length > 0 ? joined : undefined;
}

export function axeRuleId(id: string): string {
  return `OWERVA-A11Y-${id.toUpperCase()}`;
}

/**
 * Validates and normalizes raw axe-core results into Owerva schema contracts.
 * Never labels a clean automated run as "WCAG compliant".
 */
export function normalizeAxeResults(
  input: NormalizeAxeInput,
): NormalizedAxeOutput {
  const parsed = RawAxeResultsSchema.parse(input.raw);
  const axeVersion = parsed.testEngine.version;
  const ruleset = input.ruleset ?? ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
  const planned = input.planned ?? true;

  const results: TestResult[] = [];
  const findings: Finding[] = [];
  const coverage: CoverageEntry[] = [];

  for (const v of parsed.violations) {
    const ruleId = axeRuleId(v.id);
    const helpUrl = v.helpUrl ?? '';
    const help = v.help ?? v.description ?? `Resolve axe-core rule '${v.id}'`;
    const reason = `${help}${helpUrl ? ` (${helpUrl})` : ''}`;

    results.push({
      ruleId,
      ruleVersion: axeVersion,
      targetId: input.targetId,
      outcome: 'failed',
      evidenceIds: [...input.evidenceIds],
      reason,
    });
    coverage.push({
      targetId: input.targetId,
      ruleId,
      environment: input.environment,
      planned,
      outcome: 'failed',
      reason,
    });

    const nodes = v.nodes.length > 0 ? v.nodes : [{}];
    nodes.forEach((node, idx) => {
      const selector = formatNodeSelector(node.target);
      findings.push({
        observationId: `obs-${input.runId}-axe-${v.id}-${idx + 1}`,
        ruleId,
        ruleVersion: axeVersion,
        targetId: input.targetId,
        location: {
          url: input.url,
          ...(selector !== undefined ? { selector } : {}),
        },
        environment: input.environment,
        severity: mapImpactToSeverity(v.impact),
        confidence: 'high',
        verification: input.evidenceIds.length > 0 ? 'verified' : 'unverified',
        lifecycle: 'open',
        evidenceIds: [...input.evidenceIds],
        expected: help,
        actual:
          node.failureSummary ??
          `${v.description ?? v.id}${helpUrl ? ` — ${helpUrl}` : ''}`,
        remediation: `${help}${helpUrl ? ` See: ${helpUrl}` : ''}`,
      });
    });
  }

  for (const inc of parsed.incomplete) {
    const ruleId = axeRuleId(inc.id);
    const helpUrl = inc.helpUrl ?? '';
    const reason = `Automated check incomplete; manual accessibility review required: ${
      inc.help ?? inc.id
    }${helpUrl ? ` (${helpUrl})` : ''}`;

    results.push({
      ruleId,
      ruleVersion: axeVersion,
      targetId: input.targetId,
      outcome: 'manual-review',
      evidenceIds: [...input.evidenceIds],
      reason,
    });
    coverage.push({
      targetId: input.targetId,
      ruleId,
      environment: input.environment,
      planned,
      outcome: 'manual-review',
      reason,
    });

    const firstNode = inc.nodes[0];
    const selector = formatNodeSelector(firstNode?.target);
    findings.push({
      observationId: `obs-${input.runId}-axe-inc-${inc.id}`,
      ruleId,
      ruleVersion: axeVersion,
      targetId: input.targetId,
      location: {
        url: input.url,
        ...(selector !== undefined ? { selector } : {}),
      },
      environment: input.environment,
      severity: 'info',
      confidence: 'low',
      verification: 'manual-review',
      lifecycle: 'open',
      evidenceIds: [...input.evidenceIds],
      expected: inc.help ?? `Verify accessibility rule '${inc.id}'`,
      actual: inc.description ?? `axe-core reported incomplete for '${inc.id}'`,
      remediation: `${inc.help ?? 'Inspect manually'}${helpUrl ? ` See: ${helpUrl}` : ''}`,
      manualReviewReason: reason,
    });
  }

  for (const inapp of parsed.inapplicable) {
    const ruleId = axeRuleId(inapp.id);
    const reason = `Rule '${inapp.id}' is not applicable to the observed DOM`;
    results.push({
      ruleId,
      ruleVersion: axeVersion,
      targetId: input.targetId,
      outcome: 'not-tested',
      evidenceIds: [...input.evidenceIds],
      reason,
    });
    coverage.push({
      targetId: input.targetId,
      ruleId,
      environment: input.environment,
      planned: false,
      outcome: 'not-tested',
      reason,
    });
  }

  for (const pass of parsed.passes) {
    const ruleId = axeRuleId(pass.id);
    results.push({
      ruleId,
      ruleVersion: axeVersion,
      targetId: input.targetId,
      outcome: 'passed',
      evidenceIds: [...input.evidenceIds],
    });
    coverage.push({
      targetId: input.targetId,
      ruleId,
      environment: input.environment,
      planned,
      outcome: 'passed',
    });
  }

  const summaryNote =
    parsed.violations.length === 0
      ? 'No automated axe-core violations detected; automated checks do not establish full WCAG conformance.'
      : `Detected ${parsed.violations.length} axe-core rule violation(s) and ${parsed.incomplete.length} manual-review item(s).`;

  return {
    axeVersion,
    ruleset,
    results,
    findings,
    coverage,
    summaryNote,
  };
}
