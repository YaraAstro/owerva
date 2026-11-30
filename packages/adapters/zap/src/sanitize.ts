import {
  redactSensitiveEvidence,
  type ActiveSecretLease,
} from "@owerva/evidence";

const ANSI_ESCAPE_RE = new RegExp(
  `${String.fromCharCode(0x1b)}\\[[0-9;?]*[ -/]*[@-~]`,
  "g",
);

function stripControlChars(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (
      code === 0x09 ||
      code === 0x0a ||
      code === 0x0d ||
      (code >= 0x20 && code !== 0x7f)
    ) {
      out += raw[i];
    }
  }
  return out;
}
const PRIVATE_KEY_BLOCK_RE =
  /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)/gi;
const INLINE_CREDENTIAL_KV_RE =
  /\b(password|passwd|secret|token|access_token|refresh_token|id_token|api_key|apikey|client_secret|session_id|sessionid|sid)\s*([:=])\s*([^\s&;,"']+)/gi;
const BEARER_RE = /\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const SENSITIVE_HEADER_LINE_RE =
  /^(authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-session-token)\s*:\s*(.+)$/gim;
const SENSITIVE_HEADER_INLINE_RE =
  /\b(authorization|proxy-authorization|cookie|set-cookie)\s*[:=]\s*([^\r\n]+)/gi;

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "refresh_token",
  "id_token",
  "api_key",
  "apikey",
  "secret",
  "password",
  "passwd",
  "auth",
  "authorization",
  "session",
  "sessionid",
  "sid",
  "code",
  "jwt",
  "key",
  "signature",
  "sig",
  "x-amz-security-token",
  "x-amz-signature",
]);

export const DEFAULT_MAX_EVIDENCE_SNIPPET_LENGTH = 512;

export function stripHtmlTags(raw: string): string {
  return raw
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function scrubLeasedSecrets(
  text: string,
  activeSecretLeases: readonly ActiveSecretLease[],
): string {
  let out = text;
  for (const lease of activeSecretLeases) {
    if (lease.secretValue.length >= 4 && out.includes(lease.secretValue)) {
      out = out.split(lease.secretValue).join("[REDACTED-LEASE]");
    }
  }
  return out;
}

/**
 * Sanitizes URLs so userinfo credentials and sensitive query parameter values are never exported.
 */
export function sanitizeUrlForExport(
  rawUrl: string,
  activeSecretLeases: readonly ActiveSecretLease[] = [],
): string {
  const scrubbed = scrubLeasedSecrets(
    stripControlChars(rawUrl.replace(ANSI_ESCAPE_RE, "")).trim(),
    activeSecretLeases,
  );
  try {
    const parsed = new URL(scrubbed);
    if (parsed.username || parsed.password) {
      parsed.username = parsed.username ? "REDACTED" : "";
      parsed.password = parsed.password ? "REDACTED" : "";
    }
    for (const [key] of Array.from(parsed.searchParams.entries())) {
      if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
        parsed.searchParams.set(key, "[REDACTED]");
      }
    }
    return parsed.toString();
  } catch {
    return sanitizeTextForExport(scrubbed, activeSecretLeases, 512);
  }
}

/**
 * Sanitizes scanner text, request/response headers, and body snippets.
 * Redacts private keys, active secret leases, auth/cookie headers, tokens, and control sequences,
 * and bounds snippet length so raw payloads are never exported verbatim.
 */
export function sanitizeTextForExport(
  raw: string,
  activeSecretLeases: readonly ActiveSecretLease[] = [],
  maxLength = DEFAULT_MAX_EVIDENCE_SNIPPET_LENGTH,
): string {
  let text = stripControlChars(raw.replace(ANSI_ESCAPE_RE, "")).replace(
    PRIVATE_KEY_BLOCK_RE,
    "[REDACTED-PRIVATE-KEY]",
  );

  text = scrubLeasedSecrets(text, activeSecretLeases);

  try {
    text = redactSensitiveEvidence(
      text,
      "text/plain",
      activeSecretLeases,
    ).buffer.toString("utf8");
  } catch {
    text = "[REDACTED-SENSITIVE-CONTENT]";
  }

  text = text
    .replace(
      SENSITIVE_HEADER_LINE_RE,
      (_m, headerName: string) =>
        `[REDACTED-HEADER:${headerName.trim().toLowerCase()}]`,
    )
    .replace(
      SENSITIVE_HEADER_INLINE_RE,
      (_m, headerName: string) =>
        `[REDACTED-HEADER:${headerName.trim().toLowerCase()}]`,
    )
    .replace(BEARER_RE, (_m, scheme: string) => `${scheme} [REDACTED]`)
    .replace(
      INLINE_CREDENTIAL_KV_RE,
      (_m, key: string, sep: string) => `${key}${sep}[REDACTED]`,
    );

  const trimmed = text.trim();
  if (trimmed.length <= maxLength) {
    return trimmed;
  }
  return `${trimmed.slice(0, maxLength)}...[TRUNCATED]`;
}

/**
 * Produces a deep-sanitized representation of a ZAP report object suitable for EvidenceStore.
 * Strips raw HTTP request/response bodies and redacts headers, tokens, URLs, and leases.
 */
export function sanitizeZapReportForEvidence(
  rawReport: unknown,
  activeSecretLeases: readonly ActiveSecretLease[] = [],
): unknown {
  if (rawReport === null || typeof rawReport !== "object") {
    return rawReport;
  }
  if (Array.isArray(rawReport)) {
    return rawReport.map((item) =>
      sanitizeZapReportForEvidence(item, activeSecretLeases),
    );
  }
  const input = rawReport as Record<string, unknown>;
  const out: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(input)) {
    const lower = key.toLowerCase();
    if (lower === "requestbody" || lower === "request-body") {
      out[key] =
        typeof value === "string" && value.length > 0
          ? `[REDACTED-REQUEST-BODY (${Buffer.byteLength(value, "utf8")} bytes)]`
          : "";
      continue;
    }
    if (lower === "responsebody" || lower === "response-body") {
      out[key] =
        typeof value === "string" && value.length > 0
          ? `[REDACTED-RESPONSE-BODY (${Buffer.byteLength(value, "utf8")} bytes)]`
          : "";
      continue;
    }
    if (lower === "uri" || lower === "url" || lower === "@name") {
      out[key] =
        typeof value === "string"
          ? sanitizeUrlForExport(value, activeSecretLeases)
          : value;
      continue;
    }
    if (
      lower === "requestheader" ||
      lower === "request-header" ||
      lower === "responseheader" ||
      lower === "response-header" ||
      lower === "attack" ||
      lower === "evidence" ||
      lower === "otherinfo" ||
      lower === "param"
    ) {
      out[key] =
        typeof value === "string"
          ? sanitizeTextForExport(value, activeSecretLeases, 256)
          : value;
      continue;
    }
    if (typeof value === "string") {
      out[key] = sanitizeTextForExport(value, activeSecretLeases, 1024);
      continue;
    }
    out[key] = sanitizeZapReportForEvidence(value, activeSecretLeases);
  }
  return out;
}

/**
 * Produces a deep-sanitized representation of a testssl.sh report for EvidenceStore.
 */
export function sanitizeTestsslReportForEvidence(
  rawReport: unknown,
  activeSecretLeases: readonly ActiveSecretLease[] = [],
): unknown {
  if (rawReport === null || typeof rawReport !== "object") {
    return rawReport;
  }
  if (Array.isArray(rawReport)) {
    return rawReport.map((item) =>
      sanitizeTestsslReportForEvidence(item, activeSecretLeases),
    );
  }
  const input = rawReport as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (typeof value === "string") {
      out[key] = sanitizeTextForExport(value, activeSecretLeases, 512);
    } else {
      out[key] = sanitizeTestsslReportForEvidence(value, activeSecretLeases);
    }
  }
  return out;
}
