import { createHash } from 'node:crypto';
import type { Finding } from '@owerva/schema';

export function normalizeTargetForFingerprint(rawTarget: string): string {
  try {
    const parsed = new URL(rawTarget);
    parsed.hash = '';
    if (parsed.pathname.length > 1 && parsed.pathname.endsWith('/')) {
      parsed.pathname = parsed.pathname.slice(0, -1);
    }
    const sorted = new URLSearchParams(
      Array.from(parsed.searchParams.entries()).sort(([a, av], [b, bv]) =>
        a === b ? av.localeCompare(bv) : a.localeCompare(b),
      ),
    );
    const search = sorted.toString();
    parsed.search = search.length > 0 ? `?${search}` : '';
    return parsed.toString();
  } catch {
    return rawTarget.trim();
  }
}

export function normalizeSelectorForFingerprint(
  selector: string | undefined,
): string {
  if (!selector) return '';
  return selector.trim().replace(/\s+/g, ' ');
}

/**
 * Computes a stable SHA-256 fingerprint from structured finding identity:
 * ruleId + canonical target + normalized location + relevant environment.
 * Deliberately excludes mutable prose/title text.
 */
export function computeFindingFingerprint(
  finding: Pick<Finding, 'ruleId' | 'targetId' | 'location' | 'environment'>,
): string {
  const payload = JSON.stringify({
    ruleId: finding.ruleId,
    target: normalizeTargetForFingerprint(finding.targetId),
    locationUrl: normalizeTargetForFingerprint(finding.location.url),
    selector: normalizeSelectorForFingerprint(finding.location.selector),
    browser: finding.environment.browser,
    viewport: `${finding.environment.viewport.width}x${finding.environment.viewport.height}`,
  });

  return createHash('sha256').update(payload, 'utf8').digest('hex');
}
