import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  canonicalizeJson,
  hashConfig,
  loadConfigFile,
  loadConfigFromString,
  saveConfigSnapshot,
} from '../packages/config/dist/index.js';

const tempDirs: string[] = [];

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

describe('config loader and canonical hashing', () => {
  it('loads and validates examples/configs/quick.yaml as a frozen config', async () => {
    const quickPath = path.resolve('examples/configs/quick.yaml');
    const resolved = await loadConfigFile(quickPath);

    expect(resolved.config.version).toBe(1);
    expect(resolved.config.profile).toBe('quick');
    expect(resolved.config.target.baseUrl).toBe('http://127.0.0.1:4173/overflow');
    expect(resolved.config.scope.maxPages).toBe(1);
    expect(resolved.config.scope.maxDepth).toBe(0);
    expect(resolved.digest).toMatch(/^[a-f0-9]{64}$/);
    expect(Object.isFrozen(resolved.config)).toBe(true);
    expect(Object.isFrozen(resolved.config.scope)).toBe(true);
    expect(Object.isFrozen(resolved.config.viewports)).toBe(true);
  });

  it('merges explicit profile defaults for omitted fields', () => {
    const resolved = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'quick',
        target: { baseUrl: 'https://example.com' },
        scope: {
          mode: 'staging',
          allowedOrigins: ['https://example.com'],
        },
      }),
      { format: 'json' },
    );

    expect(resolved.config.scope.maxPages).toBe(1);
    expect(resolved.config.scope.maxRequests).toBe(300);
    expect(resolved.config.browsers).toEqual(['chromium']);
    expect(resolved.config.evidence.screenshots).toBe('on-failure');
  });

  it('rejects invalid URL schemes', () => {
    expect(() =>
      loadConfigFromString(
        `
version: 1
profile: quick
target:
  baseUrl: ftp://example.com/files
scope:
  mode: fixture
  allowedOrigins: [http://127.0.0.1:4173]
`,
      ),
    ).toThrow();

    expect(() =>
      loadConfigFromString(
        `
version: 1
profile: quick
target:
  baseUrl: javascript:alert(1)
scope:
  mode: fixture
  allowedOrigins: [http://127.0.0.1:4173]
`,
      ),
    ).toThrow();
  });

  it('rejects zero budget limits', () => {
    for (const field of ['maxPages', 'maxRequests', 'maxDurationMs', 'maxBytes']) {
      expect(() =>
        loadConfigFromString(
          `
version: 1
profile: quick
target:
  baseUrl: http://127.0.0.1:4173
scope:
  mode: fixture
  allowedOrigins: [http://127.0.0.1:4173]
  ${field}: 0
`,
        ),
      ).toThrow();
    }
  });

  it('rejects unrecognized schema version and unknown fields', () => {
    expect(() =>
      loadConfigFromString(
        `
version: 99
profile: quick
target:
  baseUrl: http://127.0.0.1:4173
scope:
  mode: fixture
  allowedOrigins: [http://127.0.0.1:4173]
`,
      ),
    ).toThrow(/Unsupported config schema version/);

    expect(() =>
      loadConfigFromString(
        `
version: 1
profile: quick
unknownTopLevel: true
target:
  baseUrl: http://127.0.0.1:4173
scope:
  mode: fixture
  allowedOrigins: [http://127.0.0.1:4173]
`,
      ),
    ).toThrow();
  });

  it('rejects custom YAML tags and oversized configs', () => {
    expect(() =>
      loadConfigFromString(
        `
version: 1
profile: quick
target:
  baseUrl: !custom http://127.0.0.1:4173
scope:
  mode: fixture
  allowedOrigins: [http://127.0.0.1:4173]
`,
      ),
    ).toThrow();

    expect(() =>
      loadConfigFromString('a: 1', { maxBytes: 2 }),
    ).toThrow(/exceeds maximum size/);
  });

  it('produces identical canonical JSON and SHA-256 digest when keys are reordered', () => {
    const configA = loadConfigFromString(`
version: 1
profile: quick
target:
  baseUrl: http://127.0.0.1:4173/overflow
scope:
  mode: fixture
  allowedOrigins: [http://127.0.0.1:4173]
  maxPages: 1
  maxDepth: 0
  maxRequests: 300
  maxDurationMs: 120000
  maxBytes: 20000000
browsers: [chromium]
viewports: [{width: 375, height: 812}, {width: 1440, height: 900}]
auditors: [responsive, http]
evidence: {screenshots: on-failure}
`);

    const configB = loadConfigFromString(`
evidence:
  screenshots: on-failure
auditors:
  - responsive
  - http
viewports:
  - height: 812
    width: 375
  - height: 900
    width: 1440
browsers:
  - chromium
scope:
  maxBytes: 20000000
  maxDurationMs: 120000
  maxRequests: 300
  maxDepth: 0
  maxPages: 1
  allowedOrigins:
    - http://127.0.0.1:4173
  mode: fixture
target:
  baseUrl: http://127.0.0.1:4173/overflow
profile: quick
version: 1
`);

    expect(configA.canonicalJson).toBe(configB.canonicalJson);
    expect(configA.digest).toBe(configB.digest);
    expect(hashConfig(configA.config)).toBe(configB.digest);
    expect(canonicalizeJson({ b: 1, a: { y: 2, x: 3 } })).toBe(
      '{"a":{"x":3,"y":2},"b":1}',
    );
  });

  it('saves a non-secret canonical config snapshot per run', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-config-'));
    tempDirs.push(dir);

    const resolved = await loadConfigFile(path.resolve('examples/configs/quick.yaml'));
    const snapshotPath = path.join(dir, 'runs', 'run-1', 'config.snapshot.json');
    const digest = await saveConfigSnapshot(resolved, snapshotPath);

    expect(digest).toBe(resolved.digest);
    const saved = await readFile(snapshotPath, 'utf8');
    expect(saved.trim()).toBe(resolved.canonicalJson);
  });
});
