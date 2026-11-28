export interface UrlBoundary {
  allowedOrigins: readonly string[];
  allowedPaths?: readonly string[];
}

export type UrlValidationResult =
  | {
      readonly allowed: true;
      readonly url: URL;
      readonly normalized: string;
    }
  | {
      readonly allowed: false;
      readonly reason: string;
    };

function matchesPathPrefix(pathname: string, prefix: string): boolean {
  if (prefix === '/') {
    return pathname.startsWith('/');
  }
  const normalizedPrefix = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
  return (
    pathname === normalizedPrefix ||
    pathname.startsWith(`${normalizedPrefix}/`)
  );
}

/**
 * Parses and validates a candidate URL against protocol, credential, origin,
 * and path-boundary rules. Strips fragments while preserving path and query.
 */
export function parseAndValidateUrl(
  input: string,
  boundary: UrlBoundary,
  baseUrl?: string,
): UrlValidationResult {
  if (typeof input !== 'string' || input.trim().length === 0) {
    return { allowed: false, reason: 'URL must be a non-empty string' };
  }

  let parsed: URL;
  try {
    parsed = baseUrl !== undefined ? new URL(input, baseUrl) : new URL(input);
  } catch {
    return { allowed: false, reason: `Malformed URL: ${input}` };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      allowed: false,
      reason: `Disallowed URL scheme '${parsed.protocol}'; only http and https are permitted`,
    };
  }

  if (parsed.username !== '' || parsed.password !== '') {
    return {
      allowed: false,
      reason: 'Embedded credentials in URLs are forbidden',
    };
  }

  // Strip fragment before normalization and boundary checks
  parsed.hash = '';

  if (boundary.allowedOrigins.length === 0) {
    return {
      allowed: false,
      reason: 'Scope policy has no allowedOrigins (default deny)',
    };
  }

  if (!boundary.allowedOrigins.includes(parsed.origin)) {
    return {
      allowed: false,
      reason: `Origin '${parsed.origin}' is outside approved allowedOrigins`,
    };
  }

  if (boundary.allowedPaths !== undefined && boundary.allowedPaths.length > 0) {
    const pathAllowed = boundary.allowedPaths.some((prefix) =>
      matchesPathPrefix(parsed.pathname, prefix),
    );
    if (!pathAllowed) {
      return {
        allowed: false,
        reason: `Path '${parsed.pathname}' is outside approved allowedPaths`,
      };
    }
  }

  return {
    allowed: true,
    url: parsed,
    normalized: parsed.toString(),
  };
}
