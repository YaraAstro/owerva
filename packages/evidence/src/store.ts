import { createHash, randomBytes } from "node:crypto";
import { chmod, mkdir, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  Evidence,
  type EvidenceKind,
  type RedactionStatus,
} from "@owerva/schema";

export const DEFAULT_MAX_EVIDENCE_BYTES = 10 * 1024 * 1024; // 10 MiB

const MIME_TO_EXT: Record<string, string> = {
  "image/png": "png",
  "image/jpeg": "jpg",
  "image/webp": "webp",
  "application/json": "json",
  "application/zip": "zip",
  "text/plain": "txt",
  "text/html": "html",
};

const ALLOWED_MIMES_BY_KIND: Record<EvidenceKind, ReadonlySet<string>> = {
  screenshot: new Set(["image/png", "image/jpeg", "image/webp"]),
  "dom-snapshot": new Set(["text/html", "application/json", "text/plain"]),
  har: new Set(["application/json"]),
  trace: new Set(["application/json", "application/zip", "text/plain"]),
  "console-log": new Set(["application/json", "text/plain"]),
  "network-log": new Set(["application/json", "text/plain"]),
  metrics: new Set(["application/json"]),
  "config-snapshot": new Set(["application/json"]),
  "approval-snapshot": new Set(["application/json"]),
  "quarantine-report": new Set(["application/json"]),
};

const RAW_AUTHENTICATED_CAPTURE_KINDS: ReadonlySet<EvidenceKind> = new Set([
  "screenshot",
  "trace",
  "har",
  "dom-snapshot",
]);

const PRIVATE_KEY_RE = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/;
const AUTH_HEADER_RE =
  /\b(authorization|proxy-authorization)\s*[:=]\s*([^\r\n"']+)/gi;
const COOKIE_HEADER_RE = /\b(cookie|set-cookie)\s*[:=]\s*([^\r\n]+)/gi;
const SENSITIVE_JSON_FIELD_RE =
  /("(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api_key|apiKey|password|secret|access_token|refresh_token|id_token)"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"/gi;
const HIGH_CONFIDENCE_TOKEN_RE =
  /\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b/g;

export interface ActiveSecretLease {
  readonly credentialRef: string;
  readonly secretValue: string;
  readonly leaseId?: string;
}

export interface SecretLeakIncident {
  readonly incidentId: string;
  readonly runId: string;
  readonly kind: EvidenceKind;
  readonly source: string;
  readonly credentialRef?: string;
  readonly leaseId?: string;
  readonly category: "private-key" | "leased-secret" | "token-pattern";
  readonly leakSha256: string;
  readonly detectedAt: string;
  readonly quarantineKey: string;
}

export class SecretLeakQuarantinedError extends Error {
  readonly incident: SecretLeakIncident;
  constructor(message: string, incident: SecretLeakIncident) {
    super(message);
    this.name = "SecretLeakQuarantinedError";
    this.incident = incident;
  }
}

export interface StoreEvidenceInput {
  readonly kind: EvidenceKind;
  readonly mime: string;
  readonly content: Buffer | string;
  readonly source: string;
  readonly sourceVersion: string;
  readonly hint?: string;
  readonly authenticated?: boolean;
  readonly allowAuthenticatedCapture?: boolean;
}

export interface EvidenceStoreOptions {
  readonly runId: string;
  readonly runRoot: string;
  readonly maxBytes?: number;
  readonly authenticated?: boolean;
  readonly allowAuthenticatedCapture?: boolean;
  readonly activeSecretLeases?: readonly ActiveSecretLease[];
  readonly throwOnSecretLeak?: boolean;
  readonly onSecretLeak?: (
    incident: SecretLeakIncident,
  ) => Promise<void> | void;
}

export interface RedactResult {
  readonly buffer: Buffer;
  readonly redactionStatus: RedactionStatus;
  readonly leakedMatches: ReadonlyArray<{
    readonly category: "leased-secret" | "token-pattern";
    readonly credentialRef?: string;
    readonly leaseId?: string;
    readonly leakSha256: string;
  }>;
}

function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex");
}

/**
 * Validates and redacts sensitive fields from text-based evidence.
 * Rejects private key material outright and detects leaked tokens or active leases.
 */
export function redactSensitiveEvidence(
  content: Buffer | string,
  mime: string,
  activeSecretLeases: readonly ActiveSecretLease[] = [],
): RedactResult {
  const isTextLike = mime === "application/json" || mime.startsWith("text/");

  if (!isTextLike) {
    const buf =
      typeof content === "string" ? Buffer.from(content, "utf8") : content;
    return {
      buffer: buf,
      redactionStatus: mime === "application/zip" ? "not-applicable" : "none",
      leakedMatches: [],
    };
  }

  let text = typeof content === "string" ? content : content.toString("utf8");

  if (PRIVATE_KEY_RE.test(text)) {
    throw new Error(
      "Rejected sensitive evidence containing private key material",
    );
  }

  let redacted = false;
  const leakedMatches: Array<{
    readonly category: "leased-secret" | "token-pattern";
    readonly credentialRef?: string;
    readonly leaseId?: string;
    readonly leakSha256: string;
  }> = [];

  for (const lease of activeSecretLeases) {
    if (lease.secretValue.length >= 4 && text.includes(lease.secretValue)) {
      redacted = true;
      leakedMatches.push({
        category: "leased-secret",
        credentialRef: lease.credentialRef,
        ...(lease.leaseId ? { leaseId: lease.leaseId } : {}),
        leakSha256: sha256Hex(lease.secretValue),
      });
      text = text.split(lease.secretValue).join("[QUARANTINED-REDACTED]");
    }
  }

  const replaceAndMark = (
    input: string,
    re: RegExp,
    replacer: (...args: string[]) => string,
  ): string =>
    input.replace(re, (...args) => {
      redacted = true;
      return replacer(...args);
    });

  text = replaceAndMark(text, HIGH_CONFIDENCE_TOKEN_RE, (match: string) => {
    leakedMatches.push({
      category: "token-pattern",
      leakSha256: sha256Hex(match),
    });
    return "[QUARANTINED-REDACTED]";
  });
  text = replaceAndMark(
    text,
    SENSITIVE_JSON_FIELD_RE,
    (_match, prefix: string) => `${prefix}"[REDACTED]"`,
  );
  text = replaceAndMark(
    text,
    AUTH_HEADER_RE,
    (_match, headerName: string) => `${headerName}: [REDACTED]`,
  );
  text = replaceAndMark(
    text,
    COOKIE_HEADER_RE,
    (_match, headerName: string) => `${headerName}: [REDACTED]`,
  );

  return {
    buffer: Buffer.from(text, "utf8"),
    redactionStatus: redacted ? "redacted" : "none",
    leakedMatches,
  };
}

function sanitizeHint(hint: string | undefined): string {
  if (!hint) return "";
  const cleaned = hint
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 32);
  return cleaned ? `-${cleaned}` : "";
}

async function applyRestrictiveMode(
  targetPath: string,
  mode: number,
): Promise<void> {
  try {
    await chmod(targetPath, mode);
  } catch {
    // Non-POSIX filesystems (e.g. Windows NTFS) ignore POSIX permission bits
  }
}

async function writeAtomicBytes(
  targetPath: string,
  bytes: Buffer,
): Promise<void> {
  const dir = path.dirname(targetPath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  await applyRestrictiveMode(dir, 0o700);
  const tempPath = `${targetPath}.tmp-${process.pid}-${randomBytes(4).toString("hex")}`;
  await writeFile(tempPath, bytes, { mode: 0o600 });
  await applyRestrictiveMode(tempPath, 0o600);
  await rename(tempPath, targetPath);
  await applyRestrictiveMode(targetPath, 0o600);
}

export class EvidenceStore {
  private readonly runId: string;
  private readonly runRoot: string;
  private readonly maxBytes: number;
  private readonly authenticatedDefault: boolean;
  private readonly allowAuthenticatedCaptureDefault: boolean;
  private readonly activeSecretLeases: readonly ActiveSecretLease[];
  private readonly throwOnSecretLeak: boolean;
  private readonly onSecretLeak?: (
    incident: SecretLeakIncident,
  ) => Promise<void> | void;
  private seq = 0;
  private quarantineSeq = 0;

  constructor(options: EvidenceStoreOptions) {
    this.runId = options.runId;
    this.runRoot = path.resolve(options.runRoot);
    this.maxBytes = options.maxBytes ?? DEFAULT_MAX_EVIDENCE_BYTES;
    this.authenticatedDefault = options.authenticated ?? false;
    this.allowAuthenticatedCaptureDefault =
      options.allowAuthenticatedCapture ?? false;
    this.activeSecretLeases = options.activeSecretLeases ?? [];
    this.throwOnSecretLeak = options.throwOnSecretLeak ?? false;
    this.onSecretLeak = options.onSecretLeak;
  }

  private assertWithinRunRoot(relativeKey: string): string {
    const destPath = path.resolve(this.runRoot, relativeKey);
    const rootWithSep = this.runRoot.endsWith(path.sep)
      ? this.runRoot
      : `${this.runRoot}${path.sep}`;

    if (!destPath.startsWith(rootWithSep)) {
      throw new Error("Derived evidence path escaped runRoot");
    }
    return destPath;
  }

  private async recordQuarantineIncident(input: {
    readonly kind: EvidenceKind;
    readonly source: string;
    readonly category: SecretLeakIncident["category"];
    readonly leakSha256: string;
    readonly credentialRef?: string;
    readonly leaseId?: string;
  }): Promise<SecretLeakIncident> {
    this.quarantineSeq += 1;
    const quarantineKey = `quarantine/${String(this.quarantineSeq).padStart(4, "0")}-${input.leakSha256.slice(0, 12)}.json`;
    const destPath = this.assertWithinRunRoot(quarantineKey);
    const incident: SecretLeakIncident = {
      incidentId: `qr-${this.runId}-${this.quarantineSeq}`,
      runId: this.runId,
      kind: input.kind,
      source: input.source,
      ...(input.credentialRef ? { credentialRef: input.credentialRef } : {}),
      ...(input.leaseId ? { leaseId: input.leaseId } : {}),
      category: input.category,
      leakSha256: input.leakSha256,
      detectedAt: new Date().toISOString(),
      quarantineKey,
    };

    // Never persist raw secret material in quarantine records; store metadata & hash only
    await writeAtomicBytes(
      destPath,
      Buffer.from(`${JSON.stringify(incident, null, 2)}\n`, "utf8"),
    );
    await this.onSecretLeak?.(incident);
    return incident;
  }

  async put(input: StoreEvidenceInput): Promise<Evidence> {
    const allowedMimes = ALLOWED_MIMES_BY_KIND[input.kind];
    if (!allowedMimes || !allowedMimes.has(input.mime)) {
      throw new Error(
        `Unsupported MIME type '${input.mime}' for evidence kind '${input.kind}'`,
      );
    }

    const isAuthenticated = input.authenticated ?? this.authenticatedDefault;
    const allowAuthenticatedCapture =
      input.allowAuthenticatedCapture ?? this.allowAuthenticatedCaptureDefault;

    if (
      isAuthenticated &&
      !allowAuthenticatedCapture &&
      RAW_AUTHENTICATED_CAPTURE_KINDS.has(input.kind)
    ) {
      throw new Error(
        `Raw authenticated '${input.kind}' capture is disabled by default`,
      );
    }

    let redactResult: RedactResult;
    try {
      redactResult = redactSensitiveEvidence(
        input.content,
        input.mime,
        this.activeSecretLeases,
      );
    } catch (err) {
      if (err instanceof Error && /private key/i.test(err.message)) {
        const rawText =
          typeof input.content === "string"
            ? input.content
            : input.content.toString("utf8");
        await this.recordQuarantineIncident({
          kind: input.kind,
          source: input.source,
          category: "private-key",
          leakSha256: sha256Hex(rawText),
        });
      }
      throw err;
    }

    const { buffer, redactionStatus, leakedMatches } = redactResult;

    if (leakedMatches.length > 0) {
      let lastIncident: SecretLeakIncident | undefined;
      for (const leak of leakedMatches) {
        lastIncident = await this.recordQuarantineIncident({
          kind: input.kind,
          source: input.source,
          category: leak.category,
          leakSha256: leak.leakSha256,
          ...(leak.credentialRef ? { credentialRef: leak.credentialRef } : {}),
          ...(leak.leaseId ? { leaseId: leak.leaseId } : {}),
        });
      }
      if (this.throwOnSecretLeak && lastIncident) {
        throw new SecretLeakQuarantinedError(
          `Accidental secret detected in '${input.kind}' evidence from '${input.source}'; quarantined and credential revocation triggered`,
          lastIncident,
        );
      }
    }

    if (buffer.byteLength === 0) {
      throw new Error(`Evidence payload for '${input.kind}' must not be empty`);
    }
    if (buffer.byteLength > this.maxBytes) {
      throw new Error(
        `Evidence payload exceeds maximum size (${buffer.byteLength} > ${this.maxBytes} bytes)`,
      );
    }

    this.seq += 1;
    const sha256 = createHash("sha256").update(buffer).digest("hex");
    const ext = MIME_TO_EXT[input.mime] ?? "bin";
    const hintSuffix = sanitizeHint(input.hint);

    // Derive storage key internally; never trust caller-supplied paths
    const relativeKey = `evidence/${input.kind}/${String(this.seq).padStart(4, "0")}${hintSuffix}-${sha256.slice(0, 12)}.${ext}`;
    const destPath = this.assertWithinRunRoot(relativeKey);

    await writeAtomicBytes(destPath, buffer);

    return Evidence.parse({
      id: `ev-${this.runId}-${this.seq}`,
      runId: this.runId,
      kind: input.kind,
      mime: input.mime,
      bytes: buffer.byteLength,
      sha256,
      relativeKey,
      redactionStatus,
      timestamp: new Date().toISOString(),
      source: input.source,
      sourceVersion: input.sourceVersion,
    });
  }
}
