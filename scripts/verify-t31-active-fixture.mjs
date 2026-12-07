import { spawnSync } from 'node:child_process';
import { randomBytes, createHash } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { runRestrictedChildProcess, runZapAudit } from '../packages/adapters/zap/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { ApprovalRecord } from '../packages/schema/dist/index.js';
import { BudgetTracker, createScopePolicy } from '../packages/scope/dist/index.js';

const suffix = randomBytes(5).toString('hex');
const fixtureName = `ow_t31_fixture_${suffix}`;
const target = 'http://127.0.0.1:8081/good';
const now = Date.now();
const artifacts = path.resolve('artifacts');

function podman(args) {
  const result = spawnSync('podman', args, { encoding: 'utf8', timeout: 30_000 });
  if (result.status !== 0) throw new Error(`Podman ${args[0]} failed: ${(result.stderr || result.stdout).slice(0, 300)}`);
  return result.stdout.trim();
}

const config = loadConfigFromString(JSON.stringify({
  version: 1, profile: 'fixture', target: { baseUrl: target },
  scope: { mode: 'fixture', allowedOrigins: ['http://127.0.0.1:8081'],
    maxPages: 1, maxDepth: 0, maxRequests: 100, maxBytes: 2_000_000,
    maxDurationMs: 120_000 },
  auditors: ['security'], browsers: ['chromium'],
  viewports: [{ width: 375, height: 812 }], evidence: { screenshots: 'never' },
}), { format: 'json' }).config;
const approval = ApprovalRecord.parse({
  approvalId: `t31-fixture-active-${suffix}`, project: 'owerva-fixture',
  operator: 'local-test', permissionReference: 'T31-LOCAL-FIXTURE',
  permissionBasis: 'lab-fixture-policy', domainOwnershipOnly: false,
  environment: 'fixture', allowedOrigins: ['http://127.0.0.1:8081'],
  allowedPaths: ['/good'], allowedModes: ['active-scan'],
  allowedMethods: ['GET', 'HEAD', 'POST'],
  limits: { maxRequestsPerSecond: 20, maxRequests: 100, maxDurationMs: 120_000,
    maxPages: 1, maxBytes: 2_000_000 }, permittedTestAccountRefs: [],
  issuedAt: new Date(now - 60_000).toISOString(),
  expiresAt: new Date(now + 600_000).toISOString(), revoked: false,
  reviewer: { reviewerId: 'fixture-review', status: 'approved',
    reviewedAt: new Date(now - 30_000).toISOString(),
    writtenApprovalRef: 'T31-LOCAL-FIXTURE', approvedModes: ['active-scan'],
    approvedEgress: false },
});

try {
  podman(['run', '-d', '--name', fixtureName, '--network=none', '--read-only',
    '--user=65532:65532', '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true', '--cpus=1', '--memory=128m',
    '--pids-limit=64', 'docker.io/library/node:22.20.0-bookworm-slim',
    'node', '-e', `require('http').createServer((req,res)=>{
      res.setHeader('content-type','text/html');
      res.end('<a href="/good?q=seed">Fixture</a><form method="post" action="/good"><input name="q"></form>');
    }).listen(8081,'127.0.0.1')`]);
  // The scanner shares only this network-none fixture namespace; it has no external route.
  podman(['run', '--rm', `--network=container:${fixtureName}`,
    'docker.io/library/node:22.20.0-bookworm-slim', 'node', '-e',
    `fetch('${target}').then(r=>{if(!r.ok)process.exit(1)}).catch(()=>process.exit(1))`]);
  const evidence = [];
  const result = await runZapAudit({
    runId: `run-t31-fixture-${suffix}`, jobId: `job-t31-fixture-${suffix}`,
    config, approval, requestedMode: 'active-scan', deeperScanningEnabled: true,
    requiresExternalEgress: false, policy: createScopePolicy(config),
    budget: new BudgetTracker(config.scope),
    environment: { browser: 'chromium', viewport: config.viewports[0] },
    runtime: 'podman', networkName: `container:${fixtureName}`,
    resolver: async () => [{ address: '127.0.0.1', family: 4 }],
    processRunner: async spec => {
      const executed = await runRestrictedChildProcess(spec);
      if (executed.exitCode !== 0) {
        await mkdir(artifacts, { recursive: true });
        await writeFile(path.join(artifacts, `t31-active-fixture-${suffix}.log`),
          `${executed.stdout}\n${executed.stderr}`.slice(-16_000), { flag: 'wx', mode: 0o600 });
      }
      return executed;
    },
    ceilings: { cpus: 1, memoryMb: 1024, pidsLimit: 256,
      timeoutMs: 120_000, scratchLimitMb: 128 },
    recordEvidence: async item => {
      const sha256 = createHash('sha256').update(item.content).digest('hex');
      const id = `zap-${sha256.slice(0, 16)}`;
      evidence.push({ id, kind: item.kind, sha256, content: item.content });
      return { id };
    },
  });
  await mkdir(artifacts, { recursive: true });
  const outputPath = path.join(artifacts, `t31-active-fixture-${suffix}.json`);
  await writeFile(outputPath, JSON.stringify({ target, fixtureNetwork: 'none', result, evidence }, null, 2),
    { flag: 'wx', mode: 0o600 });
  console.log(JSON.stringify({ outputPath, outcome: result.outcome,
    reason: result.outcome === 'completed' ? undefined : result.reason,
    findings: result.outcome === 'completed' ? result.normalized.findings.length : 0,
    evidenceHashesMatch: evidence.every(item => createHash('sha256').update(item.content).digest('hex') === item.sha256) }));
  if (result.outcome !== 'completed') process.exitCode = 1;
} finally {
  spawnSync('podman', ['rm', '-f', fixtureName], { encoding: 'utf8', timeout: 30_000 });
}
