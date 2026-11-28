import { evaluateScopePolicy, type ScopePolicy } from '@owerva/scope';

export type CrawlDisposition =
  | 'discovered'
  | 'tested'
  | 'excluded'
  | 'budget-skipped'
  | 'auth-required'
  | 'error';

export type CrawlFailureKind =
  | 'network'
  | 'timeout'
  | 'dns'
  | 'browser-crash'
  | 'unknown';

export interface LedgerEntry {
  readonly url: string;
  readonly normalizedUrl?: string;
  readonly depth: number;
  readonly disposition: CrawlDisposition;
  readonly routePattern?: string;
  readonly discoveredFrom?: string;
  readonly statusCode?: number;
  readonly failureKind?: CrawlFailureKind;
  readonly reason?: string;
}

export interface RouteGroupSummary {
  readonly pattern: string;
  readonly totalDiscovered: number;
  readonly sampledUrls: readonly string[];
  readonly skippedDuplicateUrls: readonly string[];
}

export interface CrawlLedgerSnapshot {
  readonly counts: Readonly<Record<CrawlDisposition, number>>;
  readonly entries: readonly LedgerEntry[];
  readonly routeGroups: readonly RouteGroupSummary[];
}

export interface FrontierItem {
  readonly url: string;
  readonly depth: number;
  readonly routePattern: string;
  readonly discoveredFrom?: string;
}

export interface EnqueueResult {
  readonly accepted: boolean;
  readonly normalizedUrl?: string;
  readonly disposition: CrawlDisposition;
  readonly reason?: string;
}

export interface FrontierOptions {
  readonly policy: ScopePolicy | null | undefined;
  readonly maxDepth: number;
  readonly maxSamplesPerRouteGroup?: number;
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NUMERIC_ID_RE = /^\d+$/;
const HEX_HASH_RE = /^[0-9a-f]{16,}$/i;

/**
 * Normalizes a URL for deterministic crawl deduplication.
 * Strips fragments, normalizes trailing slash on non-root paths, and sorts query keys.
 */
export function normalizeCrawlUrl(rawUrl: string, baseUrl?: string): string | null {
  try {
    const parsed = baseUrl !== undefined ? new URL(rawUrl, baseUrl) : new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    parsed.hash = '';
    if (parsed.pathname.length > 1 && parsed.pathname.endsWith('/')) {
      parsed.pathname = parsed.pathname.slice(0, -1);
    }
    const sortedParams = new URLSearchParams(
      Array.from(parsed.searchParams.entries()).sort(([a, av], [b, bv]) =>
        a === b ? av.localeCompare(bv) : a.localeCompare(b),
      ),
    );
    const searchStr = sortedParams.toString();
    parsed.search = searchStr.length > 0 ? `?${searchStr}` : '';
    return parsed.toString();
  } catch {
    return null;
  }
}

/**
 * Deterministically groups similar routes (e.g. /products/123 and /products/456)
 * so expensive auditors do not re-run on every duplicate parameterized page.
 */
export function classifyRoutePattern(normalizedUrl: string): string {
  const parsed = new URL(normalizedUrl);
  const segments = parsed.pathname
    .split('/')
    .filter((seg) => seg.length > 0)
    .map((seg) => {
      if (NUMERIC_ID_RE.test(seg)) return ':id';
      if (UUID_RE.test(seg)) return ':uuid';
      if (HEX_HASH_RE.test(seg)) return ':hash';
      return seg;
    });

  const basePath = `/${segments.join('/')}`;
  const queryKeys = Array.from(new Set(parsed.searchParams.keys())).sort();
  if (queryKeys.length === 0) {
    return basePath;
  }
  return `${basePath}?${queryKeys.join('&')}`;
}

export class CrawlLedger {
  private readonly counts: Record<CrawlDisposition, number> = {
    discovered: 0,
    tested: 0,
    excluded: 0,
    'budget-skipped': 0,
    'auth-required': 0,
    error: 0,
  };
  private readonly entries: LedgerEntry[] = [];
  private readonly routeGroups = new Map<
    string,
    { totalDiscovered: number; sampled: string[]; skipped: string[] }
  >();

  record(entry: LedgerEntry): void {
    this.counts[entry.disposition] += 1;
    this.entries.push(entry);
  }

  recordRouteSample(pattern: string, url: string, sampled: boolean): void {
    let group = this.routeGroups.get(pattern);
    if (!group) {
      group = { totalDiscovered: 0, sampled: [], skipped: [] };
      this.routeGroups.set(pattern, group);
    }
    group.totalDiscovered += 1;
    if (sampled) {
      group.sampled.push(url);
    } else {
      group.skipped.push(url);
    }
  }

  snapshot(): CrawlLedgerSnapshot {
    const groups: RouteGroupSummary[] = Array.from(this.routeGroups.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([pattern, data]) => ({
        pattern,
        totalDiscovered: data.totalDiscovered,
        sampledUrls: [...data.sampled],
        skippedDuplicateUrls: [...data.skipped],
      }));

    return {
      counts: { ...this.counts },
      entries: [...this.entries],
      routeGroups: groups,
    };
  }
}

export class BfsFrontier {
  private readonly policy: ScopePolicy | null | undefined;
  private readonly maxDepth: number;
  private readonly maxSamplesPerRouteGroup: number;
  private readonly queue: FrontierItem[] = [];
  private readonly seen = new Set<string>();
  private readonly groupSampleCounts = new Map<string, number>();
  readonly ledger = new CrawlLedger();

  constructor(options: FrontierOptions) {
    this.policy = options.policy;
    this.maxDepth = options.maxDepth;
    this.maxSamplesPerRouteGroup = options.maxSamplesPerRouteGroup ?? 2;
  }

  get size(): number {
    return this.queue.length;
  }

  enqueue(rawUrl: string, depth: number, discoveredFrom?: string): EnqueueResult {
    const decision = evaluateScopePolicy(this.policy, rawUrl, discoveredFrom);
    if (!decision.allowed) {
      this.ledger.record({
        url: rawUrl,
        depth,
        disposition: 'excluded',
        ...(discoveredFrom !== undefined ? { discoveredFrom } : {}),
        reason: decision.reason,
      });
      return {
        accepted: false,
        disposition: 'excluded',
        reason: decision.reason,
      };
    }

    const normalizedUrl =
      normalizeCrawlUrl(decision.normalized) ?? decision.normalized;

    if (this.seen.has(normalizedUrl)) {
      return {
        accepted: false,
        normalizedUrl,
        disposition: 'discovered',
        reason: 'Duplicate URL already seen',
      };
    }
    this.seen.add(normalizedUrl);

    const routePattern = classifyRoutePattern(normalizedUrl);

    if (depth > this.maxDepth) {
      const reason = `Depth ${depth} exceeds maxDepth ${this.maxDepth}`;
      this.ledger.record({
        url: rawUrl,
        normalizedUrl,
        depth,
        disposition: 'budget-skipped',
        routePattern,
        ...(discoveredFrom !== undefined ? { discoveredFrom } : {}),
        reason,
      });
      return {
        accepted: false,
        normalizedUrl,
        disposition: 'budget-skipped',
        reason,
      };
    }

    const currentGroupSamples = this.groupSampleCounts.get(routePattern) ?? 0;
    if (currentGroupSamples >= this.maxSamplesPerRouteGroup) {
      const reason = `Route group '${routePattern}' reached sample cap (${this.maxSamplesPerRouteGroup})`;
      this.ledger.recordRouteSample(routePattern, normalizedUrl, false);
      this.ledger.record({
        url: rawUrl,
        normalizedUrl,
        depth,
        disposition: 'budget-skipped',
        routePattern,
        ...(discoveredFrom !== undefined ? { discoveredFrom } : {}),
        reason,
      });
      return {
        accepted: false,
        normalizedUrl,
        disposition: 'budget-skipped',
        reason,
      };
    }

    this.groupSampleCounts.set(routePattern, currentGroupSamples + 1);
    this.ledger.recordRouteSample(routePattern, normalizedUrl, true);
    this.ledger.record({
      url: rawUrl,
      normalizedUrl,
      depth,
      disposition: 'discovered',
      routePattern,
      ...(discoveredFrom !== undefined ? { discoveredFrom } : {}),
    });

    this.queue.push({
      url: normalizedUrl,
      depth,
      routePattern,
      ...(discoveredFrom !== undefined ? { discoveredFrom } : {}),
    });

    return {
      accepted: true,
      normalizedUrl,
      disposition: 'discovered',
    };
  }

  dequeue(): FrontierItem | undefined {
    return this.queue.shift();
  }

  drainAsBudgetSkipped(reason: string): void {
    while (this.queue.length > 0) {
      const item = this.queue.shift()!;
      this.ledger.record({
        url: item.url,
        normalizedUrl: item.url,
        depth: item.depth,
        disposition: 'budget-skipped',
        routePattern: item.routePattern,
        ...(item.discoveredFrom !== undefined
          ? { discoveredFrom: item.discoveredFrom }
          : {}),
        reason,
      });
    }
  }
}
