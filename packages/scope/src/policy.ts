import type { AuditConfig, AuditMode } from '@owerva/schema';
import { parseAndValidateUrl, type UrlValidationResult } from './url.js';

export interface ScopePolicyOptions {
  /**
   * Public / non-fixture modes remain disabled (fail-closed) until
   * reviewed network containment is deployed.
   */
  allowNonFixtureModes?: boolean;
}

export interface ScopePolicy {
  readonly mode: AuditMode;
  readonly allowedOrigins: readonly string[];
  readonly allowedPaths?: readonly string[];
  readonly allowLoopback: boolean;
  readonly allowNonFixtureModes: boolean;
}

export type PolicyDecision =
  | {
      readonly allowed: true;
      readonly url: URL;
      readonly normalized: string;
      readonly mode: AuditMode;
    }
  | {
      readonly allowed: false;
      readonly reason: string;
    };

const LOOPBACK_HOSTNAMES = new Set(['127.0.0.1', 'localhost', '[::1]', '::1']);

export function isLoopbackHostname(hostname: string): boolean {
  return LOOPBACK_HOSTNAMES.has(hostname.toLowerCase());
}

/**
 * Builds a default-deny scope policy from a validated AuditConfig.
 * Fails closed when policy is unavailable or non-fixture modes are disabled.
 */
export function createScopePolicy(
  config: AuditConfig | undefined,
  options: ScopePolicyOptions = {},
): ScopePolicy | null {
  if (!config) {
    return null;
  }
  const allowNonFixtureModes = options.allowNonFixtureModes ?? false;
  const allowedPaths =
    config.scope.allowedPaths ?? config.target.allowedPaths ?? undefined;

  return Object.freeze({
    mode: config.scope.mode,
    allowedOrigins: Object.freeze([...config.scope.allowedOrigins]),
    ...(allowedPaths ? { allowedPaths: Object.freeze([...allowedPaths]) } : {}),
    allowLoopback: config.scope.mode === 'fixture',
    allowNonFixtureModes,
  });
}

/**
 * Evaluates whether a target URL is permitted by the active scope policy.
 * Default deny: unavailable policy or unapproved mode always rejects.
 */
export function evaluateScopePolicy(
  policy: ScopePolicy | null | undefined,
  candidateUrl: string,
  baseUrl?: string,
): PolicyDecision {
  if (!policy) {
    return {
      allowed: false,
      reason: 'Scope policy unavailable (fail closed)',
    };
  }

  if (policy.mode !== 'fixture' && !policy.allowNonFixtureModes) {
    return {
      allowed: false,
      reason: `Audit mode '${policy.mode}' is disabled until reviewed network containment is enabled`,
    };
  }

  const urlCheck: UrlValidationResult = parseAndValidateUrl(
    candidateUrl,
    {
      allowedOrigins: policy.allowedOrigins,
      ...(policy.allowedPaths ? { allowedPaths: policy.allowedPaths } : {}),
    },
    baseUrl,
  );

  if (!urlCheck.allowed) {
    return urlCheck;
  }

  if (policy.mode === 'fixture' && !isLoopbackHostname(urlCheck.url.hostname)) {
    return {
      allowed: false,
      reason: `Fixture mode permits only explicit loopback hosts, rejected '${urlCheck.url.hostname}'`,
    };
  }

  if (policy.mode !== 'fixture' && isLoopbackHostname(urlCheck.url.hostname)) {
    return {
      allowed: false,
      reason: `Non-fixture mode '${policy.mode}' forbids loopback host '${urlCheck.url.hostname}'`,
    };
  }

  return {
    allowed: true,
    url: urlCheck.url,
    normalized: urlCheck.normalized,
    mode: policy.mode,
  };
}
