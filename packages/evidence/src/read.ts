import { createHash } from 'node:crypto';
import { lstat, readFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import type { Evidence } from '@owerva/schema';
import { DEFAULT_MAX_EVIDENCE_BYTES } from './store.js';

export interface ReadEvidenceOptions {
  readonly maxBytes?: number;
}

export type ReadEvidenceResult =
  | {
      readonly ok: true;
      readonly status: 'verified' | 'redacted';
      readonly bytes: Buffer;
      readonly evidence: Evidence;
    }
  | {
      readonly ok: false;
      readonly status: 'missing' | 'corrupt' | 'rejected';
      readonly reason: string;
    };

function hasUnsafeKeySegments(relativeKey: string): boolean {
  if (
    relativeKey.length === 0 ||
    relativeKey.includes('\0') ||
    path.isAbsolute(relativeKey) ||
    relativeKey.startsWith('/') ||
    relativeKey.startsWith('\\')
  ) {
    return true;
  }
  const segments = relativeKey.split(/[\\/]/);
  return segments.some((seg) => seg === '' || seg === '.' || seg === '..');
}

/**
 * Safely reads an evidence artifact from runRoot.
 * Rejects path traversal and symlinks, enforces byte limits, and verifies SHA-256.
 */
export async function readEvidence(
  runRoot: string,
  evidence: Evidence,
  options: ReadEvidenceOptions = {},
): Promise<ReadEvidenceResult> {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_EVIDENCE_BYTES;

  if (hasUnsafeKeySegments(evidence.relativeKey)) {
    return {
      ok: false,
      status: 'rejected',
      reason: `Unsafe evidence relativeKey: '${evidence.relativeKey}'`,
    };
  }

  const resolvedRoot = path.resolve(runRoot);
  const candidatePath = path.resolve(resolvedRoot, evidence.relativeKey);
  const rootWithSep = resolvedRoot.endsWith(path.sep)
    ? resolvedRoot
    : `${resolvedRoot}${path.sep}`;

  if (!candidatePath.startsWith(rootWithSep)) {
    return {
      ok: false,
      status: 'rejected',
      reason: `Evidence key escapes runRoot: '${evidence.relativeKey}'`,
    };
  }

  // Check each path segment inside runRoot for symlinks before reading
  const segments = evidence.relativeKey.split(/[\\/]/);
  let walk = resolvedRoot;
  for (const segment of segments) {
    walk = path.join(walk, segment);
    try {
      const stat = await lstat(walk);
      if (stat.isSymbolicLink()) {
        return {
          ok: false,
          status: 'rejected',
          reason: `Symlink rejected in evidence path: '${evidence.relativeKey}'`,
        };
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        return {
          ok: false,
          status: 'missing',
          reason: `Evidence artifact missing at '${evidence.relativeKey}'`,
        };
      }
      return {
        ok: false,
        status: 'rejected',
        reason: `Failed to stat evidence path: ${
          err instanceof Error ? err.message : String(err)
        }`,
      };
    }
  }

  try {
    const [realRoot, realTarget] = await Promise.all([
      realpath(resolvedRoot),
      realpath(candidatePath),
    ]);
    const realRootWithSep = realRoot.endsWith(path.sep)
      ? realRoot
      : `${realRoot}${path.sep}`;
    if (!realTarget.startsWith(realRootWithSep)) {
      return {
        ok: false,
        status: 'rejected',
        reason: `Resolved realpath escapes runRoot: '${evidence.relativeKey}'`,
      };
    }
  } catch (err) {
    return {
      ok: false,
      status: 'missing',
      reason: `Unable to resolve evidence realpath: ${
        err instanceof Error ? err.message : String(err)
      }`,
    };
  }

  if (evidence.bytes > maxBytes) {
    return {
      ok: false,
      status: 'rejected',
      reason: `Declared evidence size ${evidence.bytes} exceeds maxBytes ${maxBytes}`,
    };
  }

  const bytes = await readFile(candidatePath);
  if (bytes.byteLength > maxBytes) {
    return {
      ok: false,
      status: 'rejected',
      reason: `Actual evidence size ${bytes.byteLength} exceeds maxBytes ${maxBytes}`,
    };
  }

  if (bytes.byteLength !== evidence.bytes) {
    return {
      ok: false,
      status: 'corrupt',
      reason: `Evidence byte length mismatch (expected ${evidence.bytes}, got ${bytes.byteLength})`,
    };
  }

  const actualSha256 = createHash('sha256').update(bytes).digest('hex');
  if (actualSha256 !== evidence.sha256) {
    return {
      ok: false,
      status: 'corrupt',
      reason: `Evidence SHA-256 mismatch (expected ${evidence.sha256}, got ${actualSha256})`,
    };
  }

  return {
    ok: true,
    status: evidence.redactionStatus === 'redacted' ? 'redacted' : 'verified',
    bytes,
    evidence,
  };
}
