import {
  BudgetTracker,
  constrainedFetch,
  type DnsResolver,
  type PinnedTransport,
  type ScopePolicy,
} from "@owerva/scope";

/** A single, unauthenticated HEAD request. No browser or active scanner runs. */
export async function inspectHostedSite(
  target: string,
  dependencies: { resolver?: DnsResolver; transport?: PinnedTransport } = {},
) {
  const url = new URL(target);
  if (url.protocol !== "https:" || url.username || url.password || url.port) {
    throw new Error(
      "Hosted inspection requires a public HTTPS URL without credentials or a custom port",
    );
  }
  const policy: ScopePolicy = {
    mode: "production",
    allowedOrigins: [url.origin],
    allowLoopback: false,
    allowNonFixtureModes: true,
  };
  const budget = new BudgetTracker({
    maxPages: 1,
    maxDepth: 0,
    maxRequests: 3,
    maxDurationMs: 15_000,
    maxBytes: 16_384,
  });
  const timeout = setTimeout(
    () => budget.cancel("Hosted inspection timed out"),
    15_000,
  );
  let result;
  try {
    result = await constrainedFetch(url.toString(), {
      policy,
      budget,
      method: "HEAD",
      maxRedirects: 2,
      ...dependencies,
    });
  } finally {
    clearTimeout(timeout);
  }
  if (result.outcome !== "completed") {
    throw new Error(result.reason);
  }
  const header = (name: string) => {
    const value = result.headers[name];
    return Array.isArray(value) ? value.join(", ") : (value ?? null);
  };
  return {
    target: url.toString(),
    finalUrl: result.finalUrl,
    status: result.status,
    redirects: result.redirectsFollowed,
    checks: {
      contentType: header("content-type"),
      strictTransportSecurity: header("strict-transport-security"),
      contentSecurityPolicy: header("content-security-policy"),
      xContentTypeOptions: header("x-content-type-options"),
      referrerPolicy: header("referrer-policy"),
    },
    coverage:
      "Single passive HEAD request; no page rendering, crawling, or active security scan",
  };
}
