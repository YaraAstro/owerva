import { createHash } from 'node:crypto';
import { mkdir, readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { parseDocument } from 'yaml';
import {
  AuditConfig,
  AuditProfile,
  SCHEMA_VERSION,
  type Sha256Hex,
} from '@owerva/schema';

export const MAX_CONFIG_BYTES = 256 * 1024;
export const MAX_CONFIG_DEPTH = 20;
export const MAX_YAML_ALIASES = 25;

export interface ResolvedConfig {
  readonly config: Readonly<AuditConfig>;
  readonly canonicalJson: string;
  readonly digest: Sha256Hex;
}

export interface LoadConfigOptions {
  format?: 'yaml' | 'json';
  maxBytes?: number;
}

interface ProfileDefaults {
  scope: {
    maxPages: number;
    maxDepth: number;
    maxRequests: number;
    maxDurationMs: number;
    maxBytes: number;
  };
  browsers: AuditConfig['browsers'];
  viewports: AuditConfig['viewports'];
  auditors: AuditConfig['auditors'];
  evidence: AuditConfig['evidence'];
}

const PROFILE_DEFAULTS: Record<AuditProfile, ProfileDefaults> = {
  fixture: {
    scope: {
      maxPages: 1,
      maxDepth: 0,
      maxRequests: 300,
      maxDurationMs: 120_000,
      maxBytes: 20_000_000,
    },
    browsers: ['chromium'],
    viewports: [{ width: 375, height: 812 }],
    auditors: ['navigation'],
    evidence: { screenshots: 'on-failure' },
  },
  quick: {
    scope: {
      maxPages: 1,
      maxDepth: 0,
      maxRequests: 300,
      maxDurationMs: 120_000,
      maxBytes: 20_000_000,
    },
    browsers: ['chromium'],
    viewports: [
      { width: 375, height: 812 },
      { width: 1440, height: 900 },
    ],
    auditors: ['responsive', 'http', 'accessibility', 'performance'],
    evidence: { screenshots: 'on-failure' },
  },
  standard: {
    scope: {
      maxPages: 10,
      maxDepth: 2,
      maxRequests: 2000,
      maxDurationMs: 600_000,
      maxBytes: 100_000_000,
    },
    browsers: ['chromium'],
    viewports: [
      { width: 375, height: 812 },
      { width: 1440, height: 900 },
    ],
    auditors: ['responsive', 'http', 'accessibility', 'performance'],
    evidence: { screenshots: 'on-failure' },
  },
  deep: {
    scope: {
      maxPages: 100,
      maxDepth: 4,
      maxRequests: 10_000,
      maxDurationMs: 1_800_000,
      maxBytes: 250_000_000,
    },
    browsers: ['chromium', 'firefox', 'webkit'],
    viewports: [
      { width: 375, height: 812 },
      { width: 768, height: 1024 },
      { width: 1440, height: 900 },
    ],
    auditors: ['responsive', 'http', 'accessibility', 'performance'],
    evidence: { screenshots: 'on-failure' },
  },
};

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function assertMaxDepth(
  value: unknown,
  maxDepth: number,
  currentDepth = 0,
  seen = new Set<object>(),
): void {
  if (currentDepth > maxDepth) {
    throw new Error(`Configuration exceeds maximum nesting depth of ${maxDepth}`);
  }
  if (typeof value !== 'object' || value === null) {
    return;
  }
  if (seen.has(value)) {
    throw new Error('Configuration contains circular references');
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      assertMaxDepth(item, maxDepth, currentDepth + 1, seen);
    }
  } else {
    for (const child of Object.values(value)) {
      assertMaxDepth(child, maxDepth, currentDepth + 1, seen);
    }
  }
  seen.delete(value);
}

function deepFreeze<T>(value: T): Readonly<T> {
  if (typeof value === 'object' && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const child of Object.values(value)) {
      deepFreeze(child);
    }
  }
  return value;
}

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => sortJsonValue(item));
  }
  if (isPlainObject(value)) {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value).sort()) {
      const child = value[key];
      if (child !== undefined) {
        sorted[key] = sortJsonValue(child);
      }
    }
    return sorted;
  }
  return value;
}

export function canonicalizeJson(value: unknown): string {
  return JSON.stringify(sortJsonValue(value));
}

export function hashConfig(config: AuditConfig): Sha256Hex {
  return createHash('sha256').update(canonicalizeJson(config), 'utf8').digest('hex');
}

function mergeProfileDefaults(raw: Record<string, unknown>): Record<string, unknown> {
  if (raw.version !== SCHEMA_VERSION) {
    throw new Error(`Unsupported config schema version: ${String(raw.version)}`);
  }
  const profile = AuditProfile.parse(raw.profile);
  const defaults = PROFILE_DEFAULTS[profile];

  const rawScope = isPlainObject(raw.scope) ? raw.scope : {};
  const rawEvidence = isPlainObject(raw.evidence) ? raw.evidence : {};

  return {
    ...raw,
    scope: {
      ...defaults.scope,
      ...rawScope,
    },
    browsers: raw.browsers ?? defaults.browsers,
    viewports: raw.viewports ?? defaults.viewports,
    auditors: raw.auditors ?? defaults.auditors,
    evidence: {
      ...defaults.evidence,
      ...rawEvidence,
    },
  };
}

export function loadConfigFromString(
  rawText: string,
  options: LoadConfigOptions = {},
): ResolvedConfig {
  const maxBytes = options.maxBytes ?? MAX_CONFIG_BYTES;
  if (Buffer.byteLength(rawText, 'utf8') > maxBytes) {
    throw new Error(`Configuration exceeds maximum size of ${maxBytes} bytes`);
  }

  let parsed: unknown;
  if (options.format === 'json') {
    parsed = JSON.parse(rawText);
  } else {
    const doc = parseDocument(rawText, {
      schema: 'core',
      customTags: [],
    });
    if (doc.errors.length > 0) {
      throw new Error(doc.errors[0]?.message ?? 'Invalid YAML configuration');
    }
    if (doc.warnings.length > 0) {
      throw new Error(
        doc.warnings[0]?.message ?? 'Unsupported YAML feature or tag',
      );
    }
    parsed = doc.toJS({ maxAliasCount: MAX_YAML_ALIASES });
  }

  assertMaxDepth(parsed, MAX_CONFIG_DEPTH);

  if (!isPlainObject(parsed)) {
    throw new Error('Configuration root must be a YAML/JSON object');
  }

  const withDefaults = mergeProfileDefaults(parsed);
  const validated = AuditConfig.parse(withDefaults);
  const frozen = deepFreeze(validated);
  const canonicalJson = canonicalizeJson(frozen);
  const digest = createHash('sha256').update(canonicalJson, 'utf8').digest('hex');

  return Object.freeze({
    config: frozen,
    canonicalJson,
    digest,
  });
}

export async function loadConfigFile(
  filePath: string,
  options: Omit<LoadConfigOptions, 'format'> = {},
): Promise<ResolvedConfig> {
  const maxBytes = options.maxBytes ?? MAX_CONFIG_BYTES;
  const fileStat = await stat(filePath);
  if (fileStat.size > maxBytes) {
    throw new Error(`Configuration file exceeds maximum size of ${maxBytes} bytes`);
  }

  const ext = path.extname(filePath).toLowerCase();
  const format = ext === '.json' ? 'json' : 'yaml';
  const rawText = await readFile(filePath, 'utf8');
  return loadConfigFromString(rawText, { ...options, format });
}

export async function saveConfigSnapshot(
  resolved: ResolvedConfig,
  snapshotPath: string,
): Promise<Sha256Hex> {
  await mkdir(path.dirname(snapshotPath), { recursive: true });
  await writeFile(snapshotPath, `${resolved.canonicalJson}\n`, 'utf8');
  return resolved.digest;
}
