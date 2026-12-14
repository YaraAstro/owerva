import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { runAudit, selectAllowedAuditors } from '../packages/core/dist/index.js';
import { startFixtureServer } from '../fixtures/web/server.mjs';

describe('web-features advisory through the core runner', () => {
  it('reports declared support limits and explicit gaps without guessing feature usage', async () => {
    const fixture = await startFixtureServer({ host: '127.0.0.1', port: 0 });
    const artifactsRoot = await mkdtemp(path.join(os.tmpdir(), 'owerva-web-features-'));
    try {
      const base = {
        version: 1, profile: 'fixture',
        target: { baseUrl: `${fixture.origin}/good` },
        scope: { mode: 'fixture', allowedOrigins: [fixture.origin], maxPages: 1, maxDepth: 0, maxRequests: 30, maxDurationMs: 30000, maxBytes: 3000000 },
        browsers: ['chromium'], viewports: [{ width: 800, height: 600 }],
        auditors: ['navigation', 'compatibility'], evidence: { screenshots: 'never' },
      };
      const run = async (webFeaturesPolicy?: object) => {
        const resolvedConfig = loadConfigFromString(JSON.stringify({ ...base, webFeaturesPolicy }), { format: 'json' });
        return runAudit({
          resolvedConfig,
          auditors: selectAllowedAuditors(resolvedConfig.config.auditors),
          artifactsRoot,
        });
      };
      const declared = await run({
        targetBrowsers: ['chromium', 'firefox', 'webkit'],
        requireBaseline: true,
        declaredFeatureIds: ['anchor-positioning'],
      });
      const declaredOutcome = declared.result.results.find((result) =>
        result.ruleId === 'OWERVA-COMPAT-WEB-FEATURES')?.outcome;
      const navigationPassed = declared.result.results.some(result =>
        result.ruleId === 'navigation.page-load' && result.outcome === 'passed');
      expect(declaredOutcome).toBe(navigationPassed ? 'manual-review' : 'not-tested');
      expect(declared.result.artifacts.some((artifact) =>
        artifact.relativeKey.includes('web-features-advisory'))).toBe(navigationPassed);

      const unknown = await run({ targetBrowsers: ['chromium'], declaredFeatureIds: ['made-up-feature'] });
      expect(unknown.result.results.find((result) => result.ruleId === 'OWERVA-COMPAT-WEB-FEATURES')?.outcome).toBe('not-tested');
      expect(unknown.exitCode).toBe(3);

      const unreachableConfig = loadConfigFromString(JSON.stringify({ ...base,
        webFeaturesPolicy: { targetBrowsers: ['chromium'], declaredFeatureIds: ['color-mix'] },
      }), { format: 'json' });
      const unreachable = await runAudit({ resolvedConfig: unreachableConfig,
        auditors: selectAllowedAuditors(unreachableConfig.config.auditors), artifactsRoot,
        transport: async () => { throw new Error('Fixture transport unavailable'); },
      });
      expect(unreachable.result.results.find(result => result.ruleId === 'OWERVA-COMPAT-WEB-FEATURES'))
        .toMatchObject({ outcome: 'not-tested', reason: expect.stringMatching(/No browser page observations/) });
      expect(unreachable.result.coverage.find(entry => entry.ruleId === 'OWERVA-COMPAT-WEB-FEATURES'))
        .toMatchObject({ planned: true, outcome: 'not-tested' });

      const absent = await run();
      expect(absent.result.results.find((result) => result.ruleId === 'OWERVA-COMPAT-WEB-FEATURES')?.outcome).toBe('not-tested');
      expect(absent.result.coverage.find((entry) => entry.ruleId === 'OWERVA-COMPAT-WEB-FEATURES')?.planned).toBe(false);
      expect(absent.exitCode).toBe(absent.result.results.some(result =>
        result.ruleId === 'navigation.page-load' && result.outcome === 'passed') ? 0 : 3);
    } finally {
      await fixture.close();
      await rm(artifactsRoot, { recursive: true, force: true });
    }
  }, 60_000);
});
