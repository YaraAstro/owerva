import { describe, expect, it } from 'vitest';
import {
  AuditResult,
  AuditRun,
  CoverageEntry,
  Evidence,
  Finding,
  IssueLifecycle,
  Outcome,
  RunEvent,
  TestResult,
  VerificationStatus,
} from '../packages/schema/dist/index.js';

const VALID_SHA256 = 'a'.repeat(64);
const VALID_ENV = {
  browser: 'chromium' as const,
  viewport: { width: 375, height: 812 },
};

describe('schema contracts', () => {
  it('validates TestResult and requires reason for non-executed or error outcomes', () => {
    expect(
      TestResult.parse({
        ruleId: 'responsive.horizontal-overflow',
        ruleVersion: '1.0.0',
        targetId: 'page-home',
        outcome: 'passed',
        evidenceIds: [],
      }).outcome,
    ).toBe('passed');

    for (const outcome of ['manual-review', 'not-tested', 'scanner-error'] as const) {
      expect(() =>
        TestResult.parse({
          ruleId: 'responsive.horizontal-overflow',
          ruleVersion: '1.0.0',
          targetId: 'page-home',
          outcome,
          evidenceIds: [],
        }),
      ).toThrow();

      expect(
        TestResult.parse({
          ruleId: 'responsive.horizontal-overflow',
          ruleVersion: '1.0.0',
          targetId: 'page-home',
          outcome,
          evidenceIds: [],
          reason: 'Navigation timed out before layout check',
        }).outcome,
      ).toBe(outcome);
    }
  });

  it('validates Finding and requires evidenceIds or manual-review reason', () => {
    const validWithEvidence = Finding.parse({
      observationId: 'obs-1',
      ruleId: 'responsive.horizontal-overflow',
      ruleVersion: '1.0.0',
      targetId: 'page-home',
      location: { url: 'http://127.0.0.1:4173/overflow', selector: 'main > div' },
      environment: VALID_ENV,
      severity: 'high',
      confidence: 'high',
      verification: 'verified',
      lifecycle: 'open',
      evidenceIds: ['ev-1'],
      expected: 'scrollWidth <= innerWidth',
      actual: 'scrollWidth is 420px at 375px viewport',
      remediation: 'Constrain overflowing container width or add overflow-x handling',
    });
    expect(validWithEvidence.lifecycle).toBe('open');

    const validManualReview = Finding.parse({
      observationId: 'obs-2',
      ruleId: 'a11y.contrast-ambiguous',
      ruleVersion: '1.0.0',
      targetId: 'page-home',
      location: { url: 'http://127.0.0.1:4173/overflow' },
      environment: VALID_ENV,
      severity: 'medium',
      confidence: 'low',
      verification: 'manual-review',
      lifecycle: 'acknowledged',
      evidenceIds: [],
      expected: 'Contrast ratio >= 4.5:1',
      actual: 'Text sits over semi-transparent gradient image',
      remediation: 'Verify computed contrast manually against background image',
      manualReviewReason: 'Background image opacity cannot be statically resolved',
    });
    expect(validManualReview.verification).toBe('manual-review');

    // Missing both evidenceIds and manualReviewReason
    expect(() =>
      Finding.parse({
        observationId: 'obs-3',
        ruleId: 'responsive.horizontal-overflow',
        ruleVersion: '1.0.0',
        targetId: 'page-home',
        location: { url: 'http://127.0.0.1:4173/overflow' },
        environment: VALID_ENV,
        severity: 'high',
        confidence: 'high',
        verification: 'verified',
        lifecycle: 'open',
        evidenceIds: [],
        expected: 'scrollWidth <= innerWidth',
        actual: 'scrollWidth is 420px',
        remediation: 'Fix layout',
      }),
    ).toThrow();

    // Malformed / unknown field rejected
    expect(() =>
      Finding.parse({
        observationId: 'obs-4',
        ruleId: 'responsive.horizontal-overflow',
        ruleVersion: '1.0.0',
        targetId: 'page-home',
        location: { url: 'http://127.0.0.1:4173/overflow' },
        environment: VALID_ENV,
        severity: 'high',
        confidence: 'high',
        verification: 'verified',
        lifecycle: 'open',
        evidenceIds: ['ev-1'],
        expected: 'a',
        actual: 'b',
        remediation: 'c',
        success: false,
      }),
    ).toThrow();
  });

  it('keeps issue lifecycle distinct from test outcome and verification', () => {
    expect(IssueLifecycle.options).toEqual([
      'open',
      'acknowledged',
      'resolved',
      'suppressed',
    ]);
    expect(Outcome.options).toEqual([
      'passed',
      'failed',
      'manual-review',
      'not-tested',
      'scanner-error',
    ]);
    expect(VerificationStatus.options).toEqual([
      'verified',
      'unverified',
      'manual-review',
    ]);
  });

  it('validates AuditRun, Evidence, RunEvent, CoverageEntry, and AuditResult', () => {
    const run = AuditRun.parse({
      runId: 'run-001',
      configDigest: VALID_SHA256,
      toolVersion: '0.1.0',
      environmentVersions: { node: '22.0.0', chromium: '130.0.0' },
      startedAt: '2026-11-28T10:00:00.000Z',
      finishedAt: '2026-11-28T10:00:05.000Z',
      state: 'completed',
      plannedWork: { totalTargets: 1, totalRules: 1, totalChecks: 1 },
      resultIds: ['res-1'],
    });
    expect(run.state).toBe('completed');

    const evidence = Evidence.parse({
      id: 'ev-1',
      runId: 'run-001',
      kind: 'screenshot',
      mime: 'image/png',
      bytes: 12345,
      sha256: VALID_SHA256,
      relativeKey: 'screenshots/page-home-375x812.png',
      redactionStatus: 'none',
      timestamp: '2026-11-28T10:00:02.000Z',
      source: 'responsive-auditor',
      sourceVersion: '1.0.0',
    });
    expect(evidence.kind).toBe('screenshot');

    // Reject path traversal in relativeKey
    expect(() =>
      Evidence.parse({
        ...evidence,
        relativeKey: '../secrets.txt',
      }),
    ).toThrow();

    const event = RunEvent.parse({
      runId: 'run-001',
      seq: 0,
      timestamp: '2026-11-28T10:00:00.000Z',
      stage: 'init',
      message: 'Initialized audit run',
    });
    expect(event.seq).toBe(0);

    const coverage = CoverageEntry.parse({
      targetId: 'page-home',
      ruleId: 'responsive.horizontal-overflow',
      environment: VALID_ENV,
      planned: true,
      outcome: 'failed',
    });
    expect(coverage.planned).toBe(true);

    const envelope = AuditResult.parse({
      runId: 'run-001',
      results: [
        {
          ruleId: 'responsive.horizontal-overflow',
          ruleVersion: '1.0.0',
          targetId: 'page-home',
          outcome: 'failed',
          evidenceIds: ['ev-1'],
        },
      ],
      findings: [
        {
          observationId: 'obs-1',
          ruleId: 'responsive.horizontal-overflow',
          ruleVersion: '1.0.0',
          targetId: 'page-home',
          location: { url: 'http://127.0.0.1:4173/overflow' },
          environment: VALID_ENV,
          severity: 'high',
          confidence: 'high',
          verification: 'verified',
          lifecycle: 'open',
          evidenceIds: ['ev-1'],
          expected: 'scrollWidth <= innerWidth',
          actual: 'scrollWidth is 420px',
          remediation: 'Fix overflow',
        },
      ],
      coverage: [coverage],
      artifacts: [evidence],
    });
    expect(envelope.results).toHaveLength(1);
    expect(envelope.findings).toHaveLength(1);
    expect(envelope.coverage).toHaveLength(1);
    expect(envelope.artifacts).toHaveLength(1);
  });
});
