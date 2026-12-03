import { mkdtemp, readFile, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { runAudit, selectAllowedAuditors } from '../packages/core/dist/index.js';
import { startFixtureServer } from '../fixtures/web/server.mjs';

describe('technical SEO through the core runner', () => {
  it('evaluates rendered good and broken fixture pages from the navigation snapshot', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    const artifactsRoot = await mkdtemp(path.join(os.tmpdir(), 'owerva-seo-run-'));
    try {
      const run = async (route: string) => {
        const config = loadConfigFromString(JSON.stringify({
          version: 1, profile: 'fixture',
          target: { baseUrl: `${fixture.origin}${route}` },
          scope: { mode: 'fixture', allowedOrigins: [fixture.origin], maxPages: 1, maxDepth: 0, maxRequests: 30, maxDurationMs: 60000, maxBytes: 5000000 },
          browsers: ['chromium'], viewports: [{ width: 800, height: 600 }],
          auditors: ['technical-seo'], evidence: { screenshots: 'never' },
        }), { format: 'json' });
        return runAudit({ resolvedConfig: config, auditors: selectAllowedAuditors(config.config.auditors), artifactsRoot });
      };
      const good = await run('/disc-good');
      const goodRules = good.result.results.filter((result) => result.ruleId.startsWith('OWERVA-DISC-'));
      expect(goodRules).toHaveLength(6);
      expect(goodRules.every((result) => result.outcome === 'passed')).toBe(true);
      const metrics = good.result.artifacts.find((item) => item.relativeKey.includes('discoverability-signals'))!;
      const saved = JSON.parse(await readFile(path.join(good.artifactDir, metrics.relativeKey), 'utf8')) as Record<string, unknown>;
      expect(saved.canonicalHrefs).toEqual([`${fixture.origin}/disc-good`]);
      expect(saved.jsonLdBlockCount).toBe(1);
      expect(saved).not.toHaveProperty('jsonLdScripts');

      const bad = await run('/disc-bad');
      const badRules = bad.result.results.filter((result) => result.ruleId.startsWith('OWERVA-DISC-'));
      expect(badRules).toHaveLength(6);
      expect(badRules.some((result) => result.ruleId === 'OWERVA-DISC-CANONICAL' && result.outcome === 'failed')).toBe(true);
      expect(badRules.some((result) => result.ruleId === 'OWERVA-DISC-STRUCTURED-DATA' && result.outcome === 'failed')).toBe(true);
    } finally {
      await fixture.close();
      await rm(artifactsRoot, { recursive: true, force: true });
    }
  }, 60_000);
});
