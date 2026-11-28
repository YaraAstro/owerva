import type {
  AuditMode,
  CoverageEntry,
  Environment,
  Finding,
  TestResult,
} from '@owerva/schema';
import { SEC_RULE_VERSION, type SecurityEvaluationOutput } from './headers.js';

export const RULE_HTTPS_HSTS = 'OWERVA-SEC-HTTPS';
export const RULE_MIXED_CONTENT = 'OWERVA-SEC-MIXED-CONTENT';

export interface ObservedTransportInput {
  readonly runId: string;
  readonly targetId: string;
  readonly url: string;
  readonly mode: AuditMode;
  readonly headers: Readonly<Record<string, string>>;
  readonly subresourceUrls: readonly string[];
  readonly tlsValid?: boolean;
  readonly environment: Environment;
  readonly evidenceIds: readonly string[];
  readonly planned?: boolean;
}

function getHeaderCaseInsensitive(
  headers: Readonly<Record<string, string>>,
  name: string,
): string | undefined {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) {
      return v;
    }
  }
  return undefined;
}

/**
 * Evaluates HTTPS/TLS, HSTS, and mixed-content applicability from observed metadata.
 * Plain HTTP fixture targets mark HTTPS/HSTS/mixed-content as inapplicable (not-tested).
 */
export function evaluateTransportSecurity(
  input: ObservedTransportInput,
): SecurityEvaluationOutput {
  const {
    runId,
    targetId,
    url,
    mode,
    headers,
    subresourceUrls,
    tlsValid,
    environment,
    evidenceIds,
    planned = true,
  } = input;

  const results: TestResult[] = [];
  const coverage: CoverageEntry[] = [];
  const findings: Finding[] = [];

  const parsedUrl = new URL(url);
  const isHttps = parsedUrl.protocol === 'https:';
  const hsts = getHeaderCaseInsensitive(headers, 'strict-transport-security');

  // 1. HTTPS / TLS / HSTS
  if (!isHttps) {
    if (mode === 'fixture' || mode === 'local') {
      const reason = `HTTPS and HSTS checks are inapplicable on '${mode}' plain HTTP target`;
      results.push({
        ruleId: RULE_HTTPS_HSTS,
        ruleVersion: SEC_RULE_VERSION,
        targetId,
        outcome: 'not-tested',
        evidenceIds: [...evidenceIds],
        reason,
      });
      coverage.push({
        targetId,
        ruleId: RULE_HTTPS_HSTS,
        environment,
        planned: false,
        outcome: 'not-tested',
        reason,
      });
    } else {
      const reason = `Target served over unencrypted HTTP in '${mode}' mode`;
      results.push({
        ruleId: RULE_HTTPS_HSTS,
        ruleVersion: SEC_RULE_VERSION,
        targetId,
        outcome: 'failed',
        evidenceIds: [...evidenceIds],
        reason,
      });
      coverage.push({
        targetId,
        ruleId: RULE_HTTPS_HSTS,
        environment,
        planned,
        outcome: 'failed',
        reason,
      });
      findings.push({
        observationId: `obs-${runId}-https`,
        ruleId: RULE_HTTPS_HSTS,
        ruleVersion: SEC_RULE_VERSION,
        targetId,
        location: { url },
        environment,
        severity: 'high',
        confidence: 'high',
        verification: evidenceIds.length > 0 ? 'verified' : 'unverified',
        lifecycle: 'open',
        evidenceIds: [...evidenceIds],
        expected: 'HTTPS transport with valid TLS and Strict-Transport-Security',
        actual: reason,
        remediation: 'Serve the site over HTTPS with a valid TLS certificate and HSTS.',
      });
    }
  } else if (tlsValid === false) {
    const reason = 'TLS certificate validation failed for HTTPS target';
    results.push({
      ruleId: RULE_HTTPS_HSTS,
      ruleVersion: SEC_RULE_VERSION,
      targetId,
      outcome: 'failed',
      evidenceIds: [...evidenceIds],
      reason,
    });
    coverage.push({
      targetId,
      ruleId: RULE_HTTPS_HSTS,
      environment,
      planned,
      outcome: 'failed',
      reason,
    });
    findings.push({
      observationId: `obs-${runId}-tls`,
      ruleId: RULE_HTTPS_HSTS,
      ruleVersion: SEC_RULE_VERSION,
      targetId,
      location: { url },
      environment,
      severity: 'high',
      confidence: 'high',
      verification: evidenceIds.length > 0 ? 'verified' : 'unverified',
      lifecycle: 'open',
      evidenceIds: [...evidenceIds],
      expected: 'Valid TLS certificate chain',
      actual: reason,
      remediation: 'Install a valid, non-expired TLS certificate matching the host.',
    });
  } else if (!hsts || !/max-age=\d+/i.test(hsts) || /max-age=0\b/i.test(hsts)) {
    const reason = 'Strict-Transport-Security header missing or max-age <= 0 on HTTPS response';
    results.push({
      ruleId: RULE_HTTPS_HSTS,
      ruleVersion: SEC_RULE_VERSION,
      targetId,
      outcome: 'failed',
      evidenceIds: [...evidenceIds],
      reason,
    });
    coverage.push({
      targetId,
      ruleId: RULE_HTTPS_HSTS,
      environment,
      planned,
      outcome: 'failed',
      reason,
    });
    findings.push({
      observationId: `obs-${runId}-hsts`,
      ruleId: RULE_HTTPS_HSTS,
      ruleVersion: SEC_RULE_VERSION,
      targetId,
      location: { url },
      environment,
      severity: 'medium',
      confidence: 'high',
      verification: evidenceIds.length > 0 ? 'verified' : 'unverified',
      lifecycle: 'open',
      evidenceIds: [...evidenceIds],
      expected: 'Strict-Transport-Security with positive max-age on HTTPS',
      actual: reason,
      remediation: 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains.',
    });
  } else {
    results.push({
      ruleId: RULE_HTTPS_HSTS,
      ruleVersion: SEC_RULE_VERSION,
      targetId,
      outcome: 'passed',
      evidenceIds: [...evidenceIds],
    });
    coverage.push({
      targetId,
      ruleId: RULE_HTTPS_HSTS,
      environment,
      planned,
      outcome: 'passed',
    });
  }

  // 2. Mixed content (applicable only on HTTPS pages)
  if (!isHttps) {
    const reason = 'Mixed-content check is inapplicable on plain HTTP origin';
    results.push({
      ruleId: RULE_MIXED_CONTENT,
      ruleVersion: SEC_RULE_VERSION,
      targetId,
      outcome: 'not-tested',
      evidenceIds: [...evidenceIds],
      reason,
    });
    coverage.push({
      targetId,
      ruleId: RULE_MIXED_CONTENT,
      environment,
      planned: false,
      outcome: 'not-tested',
      reason,
    });
  } else {
    const insecureSubresources = subresourceUrls.filter((u) =>
      u.toLowerCase().startsWith('http://'),
    );
    if (insecureSubresources.length === 0) {
      results.push({
        ruleId: RULE_MIXED_CONTENT,
        ruleVersion: SEC_RULE_VERSION,
        targetId,
        outcome: 'passed',
        evidenceIds: [...evidenceIds],
      });
      coverage.push({
        targetId,
        ruleId: RULE_MIXED_CONTENT,
        environment,
        planned,
        outcome: 'passed',
      });
    } else {
      const reason = `Observed ${insecureSubresources.length} HTTP subresource(s) on HTTPS page`;
      results.push({
        ruleId: RULE_MIXED_CONTENT,
        ruleVersion: SEC_RULE_VERSION,
        targetId,
        outcome: 'failed',
        evidenceIds: [...evidenceIds],
        reason,
      });
      coverage.push({
        targetId,
        ruleId: RULE_MIXED_CONTENT,
        environment,
        planned,
        outcome: 'failed',
        reason,
      });
      findings.push({
        observationId: `obs-${runId}-mixed-content`,
        ruleId: RULE_MIXED_CONTENT,
        ruleVersion: SEC_RULE_VERSION,
        targetId,
        location: { url },
        environment,
        severity: 'medium',
        confidence: 'high',
        verification: evidenceIds.length > 0 ? 'verified' : 'unverified',
        lifecycle: 'open',
        evidenceIds: [...evidenceIds],
        expected: 'All subresources loaded over HTTPS on an HTTPS page',
        actual: `${reason}: ${insecureSubresources.slice(0, 3).join(', ')}`,
        remediation: 'Update subresource URLs to use HTTPS.',
      });
    }
  }

  return {
    results,
    coverage,
    findings,
    artifacts: [],
  };
}
