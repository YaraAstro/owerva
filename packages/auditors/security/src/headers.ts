import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  Severity,
  TestResult,
} from '@owerva/schema';

export const SEC_RULE_VERSION = '1.0.0';
export const RULE_CSP = 'OWERVA-SEC-CSP';
export const RULE_FRAMING = 'OWERVA-SEC-FRAMING';
export const RULE_XCTO = 'OWERVA-SEC-XCTO';
export const RULE_REFERRER = 'OWERVA-SEC-REFERRER';
export const RULE_COOKIES = 'OWERVA-SEC-COOKIES';

export interface ObservedSecurityHeadersInput {
  readonly runId: string;
  readonly targetId: string;
  readonly url: string;
  readonly status: number | null;
  readonly headers: Readonly<Record<string, string>>;
  readonly environment: Environment;
  readonly evidenceIds: readonly string[];
  readonly planned?: boolean;
}

export interface SecurityEvaluationOutput {
  readonly results: readonly TestResult[];
  readonly coverage: readonly CoverageEntry[];
  readonly findings: readonly Finding[];
  readonly artifacts: readonly Evidence[];
}

function getHeader(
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

function isHtmlResponse(headers: Readonly<Record<string, string>>): boolean {
  const ct = getHeader(headers, 'content-type') ?? '';
  return ct === '' || ct.toLowerCase().includes('text/html');
}

function hasFrameAncestors(csp: string | undefined): boolean {
  if (!csp) return false;
  return /\bframe-ancestors\b/i.test(csp);
}

/**
 * Evaluates security-relevant HTTP response headers from already-observed metadata.
 * Missing headers are rated medium/low (never critical) and checked for applicability.
 */
export function evaluateSecurityHeaders(
  input: ObservedSecurityHeadersInput,
): SecurityEvaluationOutput {
  const {
    runId,
    targetId,
    url,
    headers,
    environment,
    evidenceIds,
    planned = true,
  } = input;

  const results: TestResult[] = [];
  const coverage: CoverageEntry[] = [];
  const findings: Finding[] = [];
  const html = isHtmlResponse(headers);
  const isHttps = url.startsWith('https://');
  const csp = getHeader(headers, 'content-security-policy');
  const xfo = getHeader(headers, 'x-frame-options');
  const xcto = getHeader(headers, 'x-content-type-options');
  const referrer = getHeader(headers, 'referrer-policy');
  const setCookie = getHeader(headers, 'set-cookie');

  const recordOutcome = (
    ruleId: string,
    outcome: TestResult['outcome'],
    reason?: string,
    failure?: {
      severity: Severity;
      expected: string;
      actual: string;
      remediation: string;
    },
    applicable = true,
  ) => {
    results.push({
      ruleId,
      ruleVersion: SEC_RULE_VERSION,
      targetId,
      outcome,
      evidenceIds: [...evidenceIds],
      ...(reason !== undefined ? { reason } : {}),
    });
    coverage.push({
      targetId,
      ruleId,
      environment,
      planned: applicable ? planned : false,
      outcome,
      ...(reason !== undefined ? { reason } : {}),
    });
    if (outcome === 'failed' && failure) {
      findings.push({
        observationId: `obs-${runId}-${ruleId.toLowerCase()}`,
        ruleId,
        ruleVersion: SEC_RULE_VERSION,
        targetId,
        location: { url },
        environment,
        severity: failure.severity,
        confidence: 'high',
        verification: evidenceIds.length > 0 ? 'verified' : 'unverified',
        lifecycle: 'open',
        evidenceIds: [...evidenceIds],
        expected: failure.expected,
        actual: failure.actual,
        remediation: failure.remediation,
      });
    }
  };

  // 1. Content-Security-Policy (HTML only)
  if (!html) {
    recordOutcome(
      RULE_CSP,
      'not-tested',
      'CSP check is applicable to HTML document responses only',
      undefined,
      false,
    );
  } else if (csp && csp.trim().length > 0) {
    recordOutcome(RULE_CSP, 'passed');
  } else {
    recordOutcome(RULE_CSP, 'failed', 'Missing Content-Security-Policy header', {
      severity: 'medium',
      expected: 'Content-Security-Policy header configured on HTML response',
      actual: 'Content-Security-Policy header is absent',
      remediation:
        'Configure a restrictive Content-Security-Policy header appropriate for your application.',
    });
  }

  // 2. Clickjacking / Framing protection (HTML only)
  if (!html) {
    recordOutcome(
      RULE_FRAMING,
      'not-tested',
      'Framing protection check is applicable to HTML document responses only',
      undefined,
      false,
    );
  } else if ((xfo && xfo.trim().length > 0) || hasFrameAncestors(csp)) {
    recordOutcome(RULE_FRAMING, 'passed');
  } else {
    recordOutcome(
      RULE_FRAMING,
      'failed',
      'Missing X-Frame-Options and CSP frame-ancestors directive',
      {
        severity: 'medium',
        expected: 'X-Frame-Options or CSP frame-ancestors directive present',
        actual: 'Neither X-Frame-Options nor CSP frame-ancestors was observed',
        remediation:
          "Add CSP 'frame-ancestors' (e.g. 'none' or 'self') or X-Frame-Options: DENY/SAMEORIGIN.",
      },
    );
  }

  // 3. X-Content-Type-Options: nosniff
  if (xcto && xcto.trim().toLowerCase() === 'nosniff') {
    recordOutcome(RULE_XCTO, 'passed');
  } else {
    recordOutcome(
      RULE_XCTO,
      'failed',
      'X-Content-Type-Options is missing or not set to nosniff',
      {
        severity: 'low',
        expected: 'X-Content-Type-Options: nosniff',
        actual: xcto ? `Observed '${xcto}'` : 'X-Content-Type-Options header is absent',
        remediation: 'Set X-Content-Type-Options: nosniff on HTTP responses.',
      },
    );
  }

  // 4. Referrer-Policy (HTML only)
  if (!html) {
    recordOutcome(
      RULE_REFERRER,
      'not-tested',
      'Referrer-Policy check is applicable to HTML document responses only',
      undefined,
      false,
    );
  } else if (referrer && referrer.trim().length > 0) {
    recordOutcome(RULE_REFERRER, 'passed');
  } else {
    recordOutcome(RULE_REFERRER, 'failed', 'Missing Referrer-Policy header', {
      severity: 'low',
      expected: 'Referrer-Policy header present on HTML response',
      actual: 'Referrer-Policy header is absent',
      remediation:
        'Configure Referrer-Policy (e.g. strict-origin-when-cross-origin or no-referrer).',
    });
  }

  // 5. Set-Cookie attributes (applicable only when Set-Cookie is observed)
  if (!setCookie || setCookie.trim().length === 0) {
    recordOutcome(
      RULE_COOKIES,
      'not-tested',
      'No Set-Cookie headers observed (cookie attribute check not applicable)',
      undefined,
      false,
    );
  } else {
    const issues: string[] = [];
    if (!/\bhttponly\b/i.test(setCookie)) {
      issues.push('missing HttpOnly');
    }
    if (!/\bsamesite=(strict|lax|none)\b/i.test(setCookie)) {
      issues.push('missing SameSite');
    }
    if (isHttps && !/\bsecure\b/i.test(setCookie)) {
      issues.push('missing Secure on HTTPS');
    }

    if (issues.length === 0) {
      recordOutcome(RULE_COOKIES, 'passed');
    } else {
      const reason = `Set-Cookie attribute gaps: ${issues.join(', ')}`;
      recordOutcome(RULE_COOKIES, 'failed', reason, {
        severity: 'medium',
        expected: 'Set-Cookie includes HttpOnly, SameSite, and Secure (on HTTPS)',
        actual: reason,
        remediation:
          'Set HttpOnly, SameSite=Lax/Strict, and Secure (over HTTPS) on session/sensitive cookies.',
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
