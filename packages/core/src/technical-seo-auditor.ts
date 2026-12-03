import {
  DISC_EXT_RULE_VERSION,
  RULE_DISC_CANONICAL,
  RULE_DISC_HEADINGS,
  RULE_DISC_METADATA,
  RULE_DISC_ROBOTS,
  RULE_DISC_SITEMAP,
  RULE_DISC_STRUCTURED_DATA,
  evaluateExtendedDiscoverability,
} from '@owerva/auditor-discoverability';
import type { CoverageEntry, Evidence, Finding, TestResult } from '@owerva/schema';
import type { Auditor } from './auditor.js';

const RULES = [
  RULE_DISC_CANONICAL, RULE_DISC_ROBOTS, RULE_DISC_SITEMAP,
  RULE_DISC_HEADINGS, RULE_DISC_METADATA, RULE_DISC_STRUCTURED_DATA,
] as const;

export function createTechnicalSeoAuditor(): Auditor {
  return {
    id: 'technical-seo',
    version: DISC_EXT_RULE_VERSION,
    plan(context) {
      const environment = {
        browser: context.config.browsers[0] ?? 'chromium',
        viewport: context.config.viewports[0] ?? { width: 375, height: 812 },
      };
      return RULES.map((ruleId) => ({
        ruleId, ruleVersion: DISC_EXT_RULE_VERSION, targetId: context.targetUrl, environment,
      }));
    },
    async run(context) {
      const primary = context.observations.pages[0];
      const environment = primary?.environment ?? {
        browser: context.config.browsers[0] ?? 'chromium',
        viewport: context.config.viewports[0] ?? { width: 375, height: 812 },
      };
      const signals = primary?.snapshot.discoverabilitySignals;
      if (!primary || !signals || signals.truncated) {
        const reason = !primary
          ? 'No observed page snapshot for technical SEO evaluation'
          : !signals
            ? 'Rendered discoverability signals unavailable in page snapshot'
            : 'Rendered discoverability signals exceeded bounded capture limits';
        return {
          runId: context.runId,
          results: RULES.map((ruleId): TestResult => ({
            ruleId, ruleVersion: DISC_EXT_RULE_VERSION, targetId: context.targetUrl,
            outcome: 'not-tested', evidenceIds: [], reason,
          })),
          findings: [],
          coverage: RULES.map((ruleId): CoverageEntry => ({
            targetId: context.targetUrl, ruleId, environment,
            planned: true, outcome: 'not-tested', reason,
          })),
          artifacts: [],
        };
      }

      const safeUrl = (raw: string) => {
        try {
          const parsed = new URL(raw, primary.finalUrl);
          return parsed.protocol === 'https:' || parsed.protocol === 'http:'
            ? `${parsed.origin}${parsed.pathname}` : 'invalid:';
        } catch {
          return 'invalid:';
        }
      };
      const safeSignals = {
        url: safeUrl(primary.finalUrl),
        ...signals,
        canonicalHrefs: signals.canonicalHrefs.map(safeUrl),
        responseHeaders: primary.snapshot.documentHeaders,
      };
      const evidence: Evidence = await context.recordEvidence({
        kind: 'metrics', mime: 'application/json',
        content: JSON.stringify({
          url: safeSignals.url,
          htmlLang: safeSignals.htmlLang,
          canonicalHrefs: safeSignals.canonicalHrefs,
          metaRobots: safeSignals.metaRobots,
          hasMetaDescription: Boolean(safeSignals.metaDescription.trim()),
          headingLevels: safeSignals.headings.map((heading) => heading.level),
          jsonLdBlockCount: safeSignals.jsonLdScripts.length,
          jsonLdBlockBytes: safeSignals.jsonLdScripts.map((script) => Buffer.byteLength(script)),
        }),
        source: 'technical-seo-auditor', sourceVersion: DISC_EXT_RULE_VERSION,
        hint: 'discoverability-signals',
      });
      const fetchBoundedText = async (pathname: string) => {
        const fetched = await context.fetch(new URL(pathname, primary.finalUrl).toString(), {
          category: 'subresource', maxResponseBytes: 512_000,
        });
        return fetched.outcome === 'completed' && fetched.status >= 200 && fetched.status < 300
          ? fetched.body.toString('utf8') : null;
      };
      const robotsTxtBody = await fetchBoundedText('/robots.txt');
      const sitemapXmlBody = await fetchBoundedText('/sitemap.xml');
      const evaluated = evaluateExtendedDiscoverability({
        runId: context.runId,
        targetId: primary.url,
        environment: primary.environment,
        signals: safeSignals,
        robotsTxtBody,
        sitemapXmlBody,
        observedUrls: context.observations.pages.map((page) => safeUrl(page.finalUrl)),
        evidenceIds: [...primary.evidenceIds, evidence.id],
        planned: true,
      });
      const incomplete = primary.snapshot.loadEventObserved === false;
      const reason = 'Full load event was not observed; rendered SEO signals may be incomplete';
      const results: TestResult[] = evaluated.results.map((result) =>
        incomplete && result.outcome === 'passed'
          ? { ...result, outcome: 'not-tested', reason }
          : result,
      );
      const coverage: CoverageEntry[] = evaluated.coverage.map((entry) =>
        incomplete && entry.outcome === 'passed'
          ? { ...entry, outcome: 'not-tested', reason }
          : entry,
      );
      const findings: Finding[] = [...evaluated.findings];
      return {
        runId: context.runId, results, findings, coverage, artifacts: [evidence],
      };
    },
  };
}
