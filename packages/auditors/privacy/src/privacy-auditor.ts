import {
  runApprovedBrowserSession,
  type BrowserSessionScope,
} from '@owerva/browser';
import type {
  CoverageEntry,
  Environment,
  Evidence,
  Finding,
  TestResult,
} from '@owerva/schema';
import { evaluateScopePolicy } from '@owerva/scope';

export const PRIVACY_RULE_VERSION = '1.0.0';
export const RULE_PRIVACY_PRE_CONSENT_TRACKING =
  'OWERVA-PRIV-PRE-CONSENT-TRACKING';
export const RULE_PRIVACY_COOKIE_ATTRIBUTES = 'OWERVA-PRIV-COOKIE-ATTRIBUTES';
export const RULE_PRIVACY_DESTINATION_POLICY =
  'OWERVA-PRIV-DESTINATION-POLICY';

export const PRIVACY_LEGAL_DISCLAIMER =
  'Technical browser observation only; does not constitute legal compliance determination.';

export interface ConsentPolicy {
  readonly allowedPreConsentOrigins: readonly string[];
  readonly allowedPostAcceptOrigins: readonly string[];
  readonly deniedAfterRejectOrigins: readonly string[];
  readonly requiredCookieAttributes?: {
    readonly secure?: boolean;
    readonly httpOnly?: boolean;
    readonly sameSite?: 'Strict' | 'Lax' | 'None';
  };
}

export interface ConsentJourneyConfig {
  readonly acceptSelector: string;
  readonly rejectSelector: string;
  readonly triggerActionSelector?: string;
  readonly settleMs?: number;
}

export interface SanitizedDestinationMetadata {
  readonly origin: string;
  readonly pathname: string;
  readonly queryParamKeys: readonly string[];
  readonly resourceType: string;
  readonly classification: 'allowed' | 'disallowed' | 'unknown';
}

export interface SanitizedCookieObservation {
  readonly name: string;
  readonly domain: string;
  readonly path: string;
  readonly httpOnly: boolean;
  readonly secure: boolean;
  readonly sameSite: 'Strict' | 'Lax' | 'None' | string;
  readonly hasExpiry: boolean;
}

export interface ConsentPhaseSnapshot {
  readonly phase: 'pre-consent' | 'post-reject' | 'post-accept';
  readonly cookies: readonly SanitizedCookieObservation[];
  readonly destinations: readonly SanitizedDestinationMetadata[];
}

export interface RecordPrivacyEvidence {
  (input: {
    readonly kind: 'network-log' | 'metrics' | 'screenshot';
    readonly mime: string;
    readonly content: Buffer | string;
    readonly source: string;
    readonly sourceVersion: string;
    readonly hint?: string;
  }): Promise<Evidence>;
}

export interface RunPrivacyAuditInput {
  readonly runId: string;
  readonly targetUrl: string;
  readonly scope: BrowserSessionScope;
  readonly environment?: Environment;
  readonly consentPolicy: ConsentPolicy;
  readonly journey: ConsentJourneyConfig;
  readonly recordEvidence: RecordPrivacyEvidence;
  readonly signal?: AbortSignal;
}

export interface RunPrivacyAuditOutput {
  readonly outcome: 'passed' | 'failed' | 'manual-review' | 'not-tested' | 'scanner-error';
  readonly phases: readonly ConsentPhaseSnapshot[];
  readonly results: readonly TestResult[];
  readonly findings: readonly Finding[];
  readonly coverage: readonly CoverageEntry[];
  readonly artifacts: readonly Evidence[];
  readonly disclaimer: string;
}

/**
 * Strips query values, credentials, and fragments, retaining only origin,
 * pathname, and sorted query parameter keys.
 */
export function sanitizeDestinationMetadata(
  rawUrl: string,
  resourceType: string,
  classification: 'allowed' | 'disallowed' | 'unknown',
): SanitizedDestinationMetadata {
  try {
    const parsed = new URL(rawUrl);
    const keys = Array.from(new Set(parsed.searchParams.keys())).sort();
    return {
      origin: parsed.origin,
      pathname: parsed.pathname,
      queryParamKeys: keys,
      resourceType,
      classification,
    };
  } catch {
    return {
      origin: 'invalid-url',
      pathname: '/',
      queryParamKeys: [],
      resourceType,
      classification: 'unknown',
    };
  }
}

export function classifyDestination(
  origin: string,
  phase: 'pre-consent' | 'post-reject' | 'post-accept',
  policy: ConsentPolicy,
): 'allowed' | 'disallowed' | 'unknown' {
  if (phase === 'pre-consent' || phase === 'post-reject') {
    if (policy.allowedPreConsentOrigins.includes(origin)) return 'allowed';
    if (policy.deniedAfterRejectOrigins.includes(origin)) return 'disallowed';
    return 'unknown';
  }
  if (policy.allowedPostAcceptOrigins.includes(origin)) return 'allowed';
  if (policy.allowedPreConsentOrigins.includes(origin)) return 'allowed';
  if (policy.deniedAfterRejectOrigins.includes(origin)) return 'disallowed';
  return 'unknown';
}

export async function runPrivacyAudit(
  input: RunPrivacyAuditInput,
): Promise<RunPrivacyAuditOutput> {
  const environment: Environment = input.environment ?? {
    browser: 'chromium',
    viewport: { width: 1280, height: 720 },
  };

  if (!input.scope.policy) {
    const reason = 'Scope policy unavailable (fail closed)';
    return buildPrivacyBlocked(input.targetUrl, environment, 'not-tested', reason);
  }

  const targetDecision = evaluateScopePolicy(input.scope.policy, input.targetUrl);
  if (!targetDecision.allowed) {
    return buildPrivacyBlocked(
      input.targetUrl,
      environment,
      'not-tested',
      targetDecision.reason,
    );
  }

  const settleMs = input.journey.settleMs ?? 150;
  const pageOrigin = new URL(input.targetUrl).origin;

  const session = await runApprovedBrowserSession(
    {
      browser: environment.browser,
      viewport: environment.viewport,
      run: async (page, context) => {
        let currentPhase: ConsentPhaseSnapshot['phase'] = 'pre-consent';
        const phaseRequests: Record<
          ConsentPhaseSnapshot['phase'],
          SanitizedDestinationMetadata[]
        > = {
          'pre-consent': [],
          'post-reject': [],
          'post-accept': [],
        };

        page.on('request', (req) => {
          const url = req.url();
          let origin = 'invalid-url';
          let pathname = '/';
          try {
            const parsed = new URL(url);
            origin = parsed.origin;
            pathname = parsed.pathname;
          } catch {
            // keep invalid-url
          }
          // Ignore document navigation itself for destination tracking; record API/XHR/beacon/script
          if (req.isNavigationRequest() && origin === pageOrigin) {
            return;
          }
          // For same-origin synthetic analytics endpoints, classify by policy or path
          const effectiveOrigin =
            pathname.includes('analytics') || pathname.includes('tracking')
              ? `${origin}${pathname}`
              : origin;
          const classification = classifyDestination(
            effectiveOrigin,
            currentPhase,
            input.consentPolicy,
          );
          phaseRequests[currentPhase].push(
            sanitizeDestinationMetadata(url, req.resourceType(), classification),
          );
        });

        const collectCookies = async (): Promise<
          SanitizedCookieObservation[]
        > => {
          const rawCookies = await context.cookies();
          return rawCookies.map((c) => ({
            name: c.name,
            domain: c.domain,
            path: c.path,
            httpOnly: c.httpOnly,
            secure: c.secure,
            sameSite: c.sameSite,
            hasExpiry: c.expires > 0,
          }));
        };

        // 1. Pre-consent
        currentPhase = 'pre-consent';
        const res = await page.goto(input.targetUrl, {
          waitUntil: 'networkidle',
          timeout: 15_000,
        });
        if (!res) {
          throw new Error(`No response received for ${input.targetUrl}`);
        }
        await page.waitForTimeout(settleMs);
        const preCookies = await collectCookies();

        // 2. Reject consent
        currentPhase = 'post-reject';
        await page.locator(input.journey.rejectSelector).click();
        if (input.journey.triggerActionSelector) {
          await page.locator(input.journey.triggerActionSelector).click();
        }
        await page.waitForTimeout(settleMs);
        const rejectCookies = await collectCookies();

        // 3. Accept consent
        currentPhase = 'post-accept';
        await page.locator(input.journey.acceptSelector).click();
        if (input.journey.triggerActionSelector) {
          await page.locator(input.journey.triggerActionSelector).click();
        }
        await page.waitForTimeout(settleMs);
        const acceptCookies = await collectCookies();

        const phases: ConsentPhaseSnapshot[] = [
          {
            phase: 'pre-consent',
            cookies: preCookies,
            destinations: phaseRequests['pre-consent'],
          },
          {
            phase: 'post-reject',
            cookies: rejectCookies,
            destinations: phaseRequests['post-reject'],
          },
          {
            phase: 'post-accept',
            cookies: acceptCookies,
            destinations: phaseRequests['post-accept'],
          },
        ];
        return phases;
      },
    },
    input.scope,
    input.signal,
  );

  if (session.outcome !== 'completed') {
    return buildPrivacyBlocked(
      input.targetUrl,
      environment,
      session.outcome,
      session.reason,
    );
  }

  const phases = session.value;
  const evidence = await input.recordEvidence({
    kind: 'network-log',
    mime: 'application/json',
    content: JSON.stringify(
      {
        disclaimer: PRIVACY_LEGAL_DISCLAIMER,
        phases,
      },
      null,
      2,
    ),
    source: '@owerva/auditor-privacy',
    sourceVersion: PRIVACY_RULE_VERSION,
    hint: 'privacy-consent-observations',
  });

  const results: TestResult[] = [];
  const findings: Finding[] = [];
  const coverage: CoverageEntry[] = [];
  const artifacts: Evidence[] = [evidence];

  // Rule 1: Disallowed tracking pre-consent or post-reject
  const disallowedBeforeConsent = phases
    .filter((p) => p.phase === 'pre-consent' || p.phase === 'post-reject')
    .flatMap((p) =>
      p.destinations
        .filter((d) => d.classification === 'disallowed')
        .map((d) => `${p.phase}: ${d.origin}${d.pathname}`),
    );

  if (disallowedBeforeConsent.length === 0) {
    results.push({
      ruleId: RULE_PRIVACY_PRE_CONSENT_TRACKING,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: input.targetUrl,
      outcome: 'passed',
      evidenceIds: [evidence.id],
    });
    coverage.push({
      targetId: input.targetUrl,
      ruleId: RULE_PRIVACY_PRE_CONSENT_TRACKING,
      environment,
      planned: true,
      outcome: 'passed',
    });
  } else {
    const actual = `Disallowed destination(s) observed before consent or after reject: ${disallowedBeforeConsent[0]}. ${PRIVACY_LEGAL_DISCLAIMER}`;
    results.push({
      ruleId: RULE_PRIVACY_PRE_CONSENT_TRACKING,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: input.targetUrl,
      outcome: 'failed',
      evidenceIds: [evidence.id],
      reason: actual,
    });
    coverage.push({
      targetId: input.targetUrl,
      ruleId: RULE_PRIVACY_PRE_CONSENT_TRACKING,
      environment,
      planned: true,
      outcome: 'failed',
      reason: actual,
    });
    findings.push({
      observationId: `obs-${input.runId}-priv-pre-consent`,
      ruleId: RULE_PRIVACY_PRE_CONSENT_TRACKING,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: input.targetUrl,
      location: { url: input.targetUrl },
      environment,
      severity: 'high',
      confidence: 'high',
      verification: 'verified',
      lifecycle: 'open',
      evidenceIds: [evidence.id],
      expected:
        'No disallowed analytics/tracking requests fire before explicit accept or after reject',
      actual,
      remediation:
        'Gate analytics/tracking requests behind explicit user accept state.',
    });
  }

  // Rule 2: Unknown destinations stay unknown (manual-review)
  const unknownDests = phases.flatMap((p) =>
    p.destinations
      .filter((d) => d.classification === 'unknown')
      .map((d) => `${p.phase}: ${d.origin}${d.pathname}`),
  );
  if (unknownDests.length === 0) {
    results.push({
      ruleId: RULE_PRIVACY_DESTINATION_POLICY,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: input.targetUrl,
      outcome: 'passed',
      evidenceIds: [evidence.id],
    });
    coverage.push({
      targetId: input.targetUrl,
      ruleId: RULE_PRIVACY_DESTINATION_POLICY,
      environment,
      planned: true,
      outcome: 'passed',
    });
  } else {
    const reason = `Unknown destination(s) not listed in supplied consent policy (${unknownDests[0]}); stays unknown. ${PRIVACY_LEGAL_DISCLAIMER}`;
    results.push({
      ruleId: RULE_PRIVACY_DESTINATION_POLICY,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: input.targetUrl,
      outcome: 'manual-review',
      evidenceIds: [evidence.id],
      reason,
    });
    coverage.push({
      targetId: input.targetUrl,
      ruleId: RULE_PRIVACY_DESTINATION_POLICY,
      environment,
      planned: true,
      outcome: 'manual-review',
      reason,
    });
    findings.push({
      observationId: `obs-${input.runId}-priv-unknown-dest`,
      ruleId: RULE_PRIVACY_DESTINATION_POLICY,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: input.targetUrl,
      location: { url: input.targetUrl },
      environment,
      severity: 'info',
      confidence: 'medium',
      verification: 'manual-review',
      lifecycle: 'open',
      evidenceIds: [evidence.id],
      expected: 'All observed destinations are classified in the supplied consent policy',
      actual: reason,
      remediation:
        'Classify the observed destination in the consent policy or remove unintended requests.',
      manualReviewReason: reason,
    });
  }

  // Rule 3: Cookie attributes against policy
  const reqAttrs = input.consentPolicy.requiredCookieAttributes;
  const allCookies = phases.flatMap((p) => p.cookies);
  const weakCookies = reqAttrs
    ? allCookies.filter(
        (c) =>
          (reqAttrs.secure === true && !c.secure) ||
          (reqAttrs.httpOnly === true && !c.httpOnly) ||
          (reqAttrs.sameSite !== undefined && c.sameSite !== reqAttrs.sameSite),
      )
    : [];

  if (weakCookies.length === 0) {
    results.push({
      ruleId: RULE_PRIVACY_COOKIE_ATTRIBUTES,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: input.targetUrl,
      outcome: 'passed',
      evidenceIds: [evidence.id],
    });
    coverage.push({
      targetId: input.targetUrl,
      ruleId: RULE_PRIVACY_COOKIE_ATTRIBUTES,
      environment,
      planned: true,
      outcome: 'passed',
    });
  } else {
    const actual = `Cookie '${weakCookies[0]!.name}' did not match required attributes (sameSite=${weakCookies[0]!.sameSite}, secure=${weakCookies[0]!.secure}, httpOnly=${weakCookies[0]!.httpOnly}). ${PRIVACY_LEGAL_DISCLAIMER}`;
    results.push({
      ruleId: RULE_PRIVACY_COOKIE_ATTRIBUTES,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: input.targetUrl,
      outcome: 'failed',
      evidenceIds: [evidence.id],
      reason: actual,
    });
    coverage.push({
      targetId: input.targetUrl,
      ruleId: RULE_PRIVACY_COOKIE_ATTRIBUTES,
      environment,
      planned: true,
      outcome: 'failed',
      reason: actual,
    });
    findings.push({
      observationId: `obs-${input.runId}-priv-cookie-attrs`,
      ruleId: RULE_PRIVACY_COOKIE_ATTRIBUTES,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: input.targetUrl,
      location: { url: input.targetUrl },
      environment,
      severity: 'medium',
      confidence: 'high',
      verification: 'verified',
      lifecycle: 'open',
      evidenceIds: [evidence.id],
      expected: 'Observed cookies satisfy configured SameSite/Secure/HttpOnly attributes',
      actual,
      remediation: 'Update Set-Cookie attributes to match policy.',
    });
  }

  let overallOutcome: RunPrivacyAuditOutput['outcome'] = 'passed';
  if (results.some((r) => r.outcome === 'failed')) {
    overallOutcome = 'failed';
  } else if (results.some((r) => r.outcome === 'manual-review')) {
    overallOutcome = 'manual-review';
  }

  return {
    outcome: overallOutcome,
    phases,
    results,
    findings,
    coverage,
    artifacts,
    disclaimer: PRIVACY_LEGAL_DISCLAIMER,
  };
}

function buildPrivacyBlocked(
  targetUrl: string,
  environment: Environment,
  outcome: 'not-tested' | 'scanner-error',
  reason: string,
): RunPrivacyAuditOutput {
  const ruleIds = [
    RULE_PRIVACY_PRE_CONSENT_TRACKING,
    RULE_PRIVACY_DESTINATION_POLICY,
    RULE_PRIVACY_COOKIE_ATTRIBUTES,
  ];
  return {
    outcome,
    phases: [],
    results: ruleIds.map((ruleId) => ({
      ruleId,
      ruleVersion: PRIVACY_RULE_VERSION,
      targetId: targetUrl,
      outcome,
      evidenceIds: [],
      reason,
    })),
    findings: [],
    coverage: ruleIds.map((ruleId) => ({
      targetId: targetUrl,
      ruleId,
      environment,
      planned: true,
      outcome,
      reason,
    })),
    artifacts: [],
    disclaimer: PRIVACY_LEGAL_DISCLAIMER,
  };
}
