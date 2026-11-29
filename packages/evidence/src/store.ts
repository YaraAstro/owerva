import { createHash, randomBytes } from 'node:crypto';
import { mkdir, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  Evidence,
  type EvidenceKind,
  type RedactionStatus,
} from '@owerva/schema';

export const DEFAULT_MAX_EVIDENCE_BYTES = 10 * 1024 * 1024; // 10 MiB

const MIME_TO_EXT: Record<string, string> = {
  'image/png': 'png',
  'image/jpeg': 'jpg',
  'image/webp': 'webp',
  'application/json': 'json',
  'application/zip': 'zip',
  'text/plain': 'txt',
  'text/html': 'html',
};

const ALLOWED_MIMES_BY_KIND: Record<EvidenceKind, ReadonlySet<string>> = {
  screenshot: new Set(['image/png', 'image/jpeg', 'image/webp']),
  'dom-snapshot': new Set(['text/html', 'application/json', 'text/plain']),
  har: new Set(['application/json']),
  trace: new Set(['application/json', 'application/zip', 'text/plain']),
  'console-log': new Set(['application/json', 'text/plain']),
  'network-log': new Set(['application/json', 'text/plain']),
  metrics: new Set(['application/json']),
  'config-snapshot': new Set(['application/json']),
};

const PRIVATE_KEY_RE = /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/;
const AUTH_HEADER_RE = /\b(authorization|proxy-authorization)\s*[:=]\s*([^\r\n"']+)/gi;
const COOKIE_HEADER_RE = /\b(cookie|set-cookie)\s*[:=]\s*([^\r\n]+)/gi;
const SENSITIVE_JSON_FIELD_RE =
  /("(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|api_key|apiKey|password|secret|access_token|refresh_token|id_token)"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"/gi;

export interface StoreEvidenceInput {
  readonly kind: EvidenceKind;
  readonly mime: string;
  readonly content: Buffer | string;
  readonly source: string;
  readonly sourceVersion: string;
  readonly hint?: string;
}

export interface EvidenceStoreOptions {
  readonly runId: string;
  readonly runRoot: string;
  readonly maxBytes?: number;
}

export interface RedactResult {
  readonly buffer: Buffer;
  readonly redactionStatus: RedactionStatus;
}

/**
 * Validates and redacts sensitive fields from text-based evidence.
 * Rejects private key material outright.
 */
export function redactSensitiveEvidence(
  content: Buffer | string,
  mime: string,
): RedactResult {
  const isTextLike =
    mime === 'application/json' || mime.startsWith('text/');

  if (!isTextLike) {
    const buf = typeof content === 'string' ? Buffer.from(content, 'utf8') : content;
    return {
      buffer: buf,
      redactionStatus: mime === 'application/zip' ? 'not-applicable' : 'none',
    };
  }

  let text = typeof content === 'string' ? content : content.toString('utf8');

  if (PRIVATE_KEY_RE.test(text)) {
    throw new Error('Rejected sensitive evidence containing private key material');
  }

  let redacted = false;
  const replaceAndMark = (
    input: string,
    re: RegExp,
    replacer: (...args: string[]) => string,
  ): string =>
    input.replace(re, (...args) => {
      redacted = true;
      return replacer(...args);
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
    buffer: Buffer.from(text, 'utf8'),
    redactionStatus: redacted ? 'redacted' : 'none',
  };
}

function sanitizeHint(hint: string | undefined): string {
  if (!hint) return '';
  const cleaned = hint
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  return cleaned ? `-${cleaned}` : '';
}

async function writeAtomicBytes(targetPath: string, bytes: Buffer): Promise<void> {
  await mkdir(path.dirname(targetPath), { recursive: true });
  const tempPath = `${targetPath}.tmp-${process.pid}-${randomBytes(4).toString('hex')}`;
  await writeFile(tempPath, bytes);
  await rename(tempPath, targetPath);
}

export class EvidenceStore {
  private readonly runId: string;
  private readonly runRoot: string;
  private readonly maxBytes: number;
  private seq = 0;

  constructor(options: EvidenceStoreOptions) {
    this.runId = options.runId;
    this.runRoot = path.resolve(options.runRoot);
    this.maxBytes = options.maxBytes ?? DEFAULT_MAX_EVIDENCE_BYTES;
  }

  async put(input: StoreEvidenceInput): Promise<Evidence> {
    const allowedMimes = ALLOWED_MIMES_BY_KIND[input.kind];
    if (!allowedMimes || !allowedMimes.has(input.mime)) {
      throw new Error(
        `Unsupported MIME type '${input.mime}' for evidence kind '${input.kind}'`,
      );
    }

    const { buffer, redactionStatus } = redactSensitiveEvidence(
      input.content,
      input.mime,
    );

    if (buffer.byteLength === 0) {
      throw new Error(`Evidence payload for '${input.kind}' must not be empty`);
    }
    if (buffer.byteLength > this.maxBytes) {
      throw new Error(
        `Evidence payload exceeds maximum size (${buffer.byteLength} > ${this.maxBytes} bytes)`,
      );
    }

    this.seq += 1;
    const sha256 = createHash('sha256').update(buffer).digest('hex');
    const ext = MIME_TO_EXT[input.mime] ?? 'bin';
    const hintSuffix = sanitizeHint(input.hint);

    // Derive storage key internally; never trust caller-supplied paths
    const relativeKey = `evidence/${input.kind}/${String(this.seq).padStart(4, '0')}${hintSuffix}-${sha256.slice(0, 12)}.${ext}`;
    const destPath = path.resolve(this.runRoot, relativeKey);
    const rootWithSep = this.runRoot.endsWith(path.sep)
      ? this.runRoot
      : `${this.runRoot}${path.sep}`;

    if (!destPath.startsWith(rootWithSep)) {
      throw new Error('Derived evidence path escaped runRoot');
    }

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
