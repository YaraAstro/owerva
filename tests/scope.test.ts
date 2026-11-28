import { afterEach, describe, expect, it } from 'vitest';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import {
  BudgetTracker,
  classifyIpAddress,
  constrainedFetch,
  createScopePolicy,
  evaluateScopePolicy,
  parseAndValidateUrl,
  type DnsResolver,
  type PinnedTransport,
} from '../packages/scope/dist/index.js';
import {
  startFixtureServer,
  startSinkServer,
} from '../fixtures/web/server.mjs';

const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanups.splice(0).map((fn) => fn()));
});

function makeFixtureConfig(allowedOrigins: string[], allowedPaths?: string[]) {
  return loadConfigFromString(
    JSON.stringify({
      version: 1,
      profile: 'quick',
      target: { baseUrl: `${allowedOrigins[0]}/good` },
      scope: {
        mode: 'fixture',
        allowedOrigins,
        ...(allowedPaths ? { allowedPaths } : {}),
      },
    }),
    { format: 'json' },
  ).config;
}

describe('scope URL, policy, and transport containment', () => {
  it('enforces exact origin, path boundary, fragment stripping, and query retention', () => {
    const boundary = {
      allowedOrigins: ['https://app.example.com'],
      allowedPaths: ['/app'],
    };

    const ok = parseAndValidateUrl(
      'https://app.example.com/app/items?page=2#section-1',
      boundary,
    );
    expect(ok.allowed).toBe(true);
    if (ok.allowed) {
      expect(ok.normalized).toBe('https://app.example.com/app/items?page=2');
    }

    // Path boundary must not match /app-admin
    const boundaryBypass = parseAndValidateUrl(
      'https://app.example.com/app-admin',
      boundary,
    );
    expect(boundaryBypass.allowed).toBe(false);

    // Lookalike hosts rejected
    expect(
      parseAndValidateUrl('https://app.example.com.evil.test/app', boundary)
        .allowed,
    ).toBe(false);
    expect(
      parseAndValidateUrl('https://127.0.0.1.nip.io/app', boundary).allowed,
    ).toBe(false);

    // Embedded credentials rejected
    expect(
      parseAndValidateUrl('https://user:pass@app.example.com/app', boundary)
        .allowed,
    ).toBe(false);
    expect(
      parseAndValidateUrl('https://user@app.example.com/app', boundary).allowed,
    ).toBe(false);

    // Unsafe schemes rejected
    for (const badUrl of [
      'ftp://app.example.com/app',
      'file:///etc/passwd',
      'javascript:alert(1)',
      'data:text/html,<h1>x</h1>',
    ]) {
      expect(parseAndValidateUrl(badUrl, boundary).allowed).toBe(false);
    }
  });

  it('fails closed when policy is unavailable or non-fixture mode is disabled', () => {
    expect(
      evaluateScopePolicy(null, 'http://127.0.0.1:4173/good').allowed,
    ).toBe(false);

    const stagingConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'quick',
        target: { baseUrl: 'https://staging.example.com' },
        scope: {
          mode: 'staging',
          allowedOrigins: ['https://staging.example.com'],
        },
      }),
      { format: 'json' },
    ).config;

    const disabledPolicy = createScopePolicy(stagingConfig);
    expect(
      evaluateScopePolicy(disabledPolicy, 'https://staging.example.com/').allowed,
    ).toBe(false);

    // Fixture mode is not a global override for non-loopback hosts
    const fixtureConfig = makeFixtureConfig(['http://127.0.0.1:4173']);
    const fixturePolicy = createScopePolicy(fixtureConfig);
    expect(
      evaluateScopePolicy(fixturePolicy, 'https://example.com/good').allowed,
    ).toBe(false);
  });

  it('classifies alternate IPv4/IPv6, mapped, private, link-local, and metadata addresses', () => {
    expect(classifyIpAddress('127.0.0.1')).toBe('loopback');
    expect(classifyIpAddress('::1')).toBe('loopback');
    expect(classifyIpAddress('::ffff:127.0.0.1')).toBe('loopback');
    expect(classifyIpAddress('::ffff:7f00:1')).toBe('loopback');
    expect(classifyIpAddress('169.254.169.254')).toBe('link-local');
    expect(classifyIpAddress('::ffff:169.254.169.254')).toBe('link-local');
    expect(classifyIpAddress('fe80::1')).toBe('link-local');
    expect(classifyIpAddress('10.0.0.1')).toBe('private');
    expect(classifyIpAddress('172.16.5.4')).toBe('private');
    expect(classifyIpAddress('192.168.1.1')).toBe('private');
    expect(classifyIpAddress('fc00::1')).toBe('private');
    expect(classifyIpAddress('100.64.0.1')).toBe('cgnat');
    expect(classifyIpAddress('93.184.216.34')).toBe('public');

    // Alternate URL address forms normalize and are rejected in public mode
    const publicConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'quick',
        target: { baseUrl: 'https://public.example.com' },
        scope: {
          mode: 'production',
          allowedOrigins: ['https://public.example.com'],
        },
      }),
      { format: 'json' },
    ).config;
    const publicPolicy = createScopePolicy(publicConfig, {
      allowNonFixtureModes: true,
    });

    for (const alt of [
      'http://0x7f000001/',
      'http://2130706433/',
      'http://0177.0.0.1/',
      'http://[::ffff:127.0.0.1]/',
    ]) {
      expect(evaluateScopePolicy(publicPolicy, alt).allowed).toBe(false);
    }
  });

  it('blocks denied resolved destinations (DNS rebinding) before transport connects', async () => {
    const publicConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'quick',
        target: { baseUrl: 'https://target.example.com' },
        scope: {
          mode: 'production',
          allowedOrigins: ['https://target.example.com'],
        },
      }),
      { format: 'json' },
    ).config;
    const policy = createScopePolicy(publicConfig, {
      allowNonFixtureModes: true,
    });
    const budget = new BudgetTracker(publicConfig.scope);

    let transportCalled = false;
    const transportDouble: PinnedTransport = async () => {
      transportCalled = true;
      return { status: 200, headers: {}, body: Buffer.from('should-not-connect') };
    };

    // DNS returns metadata IP alongside a public IP -> must reject all
    const evilDns: DnsResolver = async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '169.254.169.254', family: 4 },
    ];

    const res = await constrainedFetch('https://target.example.com/api', {
      policy,
      budget,
      resolver: evilDns,
      transport: transportDouble,
    });

    expect(res.outcome).toBe('not-tested');
    expect(transportCalled).toBe(false);
  });

  it('pins the validated IP so transport cannot connect to a different address', async () => {
    const publicConfig = loadConfigFromString(
      JSON.stringify({
        version: 1,
        profile: 'quick',
        target: { baseUrl: 'https://target.example.com' },
        scope: {
          mode: 'production',
          allowedOrigins: ['https://target.example.com'],
        },
      }),
      { format: 'json' },
    ).config;
    const policy = createScopePolicy(publicConfig, {
      allowNonFixtureModes: true,
    });
    const budget = new BudgetTracker(publicConfig.scope);

    let seenPinnedIp = '';
    const transportDouble: PinnedTransport = async (req) => {
      seenPinnedIp = req.pinnedAddress;
      return { status: 200, headers: {}, body: Buffer.from('ok') };
    };
    const dnsDouble: DnsResolver = async () => [
      { address: '93.184.216.34', family: 4 },
    ];

    const res = await constrainedFetch('https://target.example.com/page', {
      policy,
      budget,
      resolver: dnsDouble,
      transport: transportDouble,
    });

    expect(res.outcome).toBe('completed');
    if (res.outcome === 'completed') {
      expect(res.pinnedAddress).toBe('93.184.216.34');
      expect(seenPinnedIp).toBe('93.184.216.34');
    }
  });

  it('fetches explicit loopback fixture and blocks redirect to controlled sink', async () => {
    const sink = await startSinkServer({ host: '127.0.0.1', port: 0 });
    cleanups.push(sink.close);

    const fixture = await startFixtureServer({
      host: '127.0.0.1',
      port: 0,
      sinkOrigin: sink.origin,
    });
    cleanups.push(fixture.close);

    const config = makeFixtureConfig([fixture.origin]);
    const policy = createScopePolicy(config);
    const budget = new BudgetTracker(config.scope);

    // Allowed fixture route succeeds
    const goodRes = await constrainedFetch(`${fixture.origin}/good`, {
      policy,
      budget,
    });
    expect(goodRes.outcome).toBe('completed');
    if (goodRes.outcome === 'completed') {
      expect(goodRes.status).toBe(200);
      expect(goodRes.body.toString('utf8')).toContain('Good page');
    }

    // Redirect to controlled sink is blocked before hitting sink
    const redirectRes = await constrainedFetch(
      `${fixture.origin}/redirect-sink`,
      { policy, budget },
    );
    expect(redirectRes.outcome).toBe('not-tested');
    if (redirectRes.outcome !== 'completed') {
      expect(redirectRes.reason).toContain('outside approved allowedOrigins');
    }
    expect(sink.requests).toHaveLength(0);
  });
});
