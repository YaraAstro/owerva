import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { buildZapInvocationSpec, parseZapReport, runRestrictedChildProcess, translateZapPlan } from
  '../packages/adapters/zap/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { ApprovalRecord } from '../packages/schema/dist/index.js';
import { WorkerBroker } from '../packages/core/dist/index.js';

const suffix = randomBytes(5).toString('hex');
const multipath = process.argv.includes('--multipath');
const allowedPathnames = multipath ? ['/', '/collection', '/contact'] : ['/good'];
const scannerNetwork = `ow_zap_active_scanner_${suffix}`;
const brokerNetwork = `ow_zap_active_brokernet_${suffix}`;
const broker = `ow_zap_active_broker_${suffix}`;
const proxy = `ow_zap_active_proxy_${suffix}`;
const artifactRoot = path.resolve('artifacts');
await mkdir(artifactRoot, { recursive: true });
const scratch = await mkdtemp(path.join(artifactRoot, '.active-proxy-smoke-'));
const token = randomBytes(32).toString('base64url');
const now = Date.now();
const config = loadConfigFromString(JSON.stringify({ version: 1, profile: 'standard',
  target: { baseUrl: `https://staging.example.com${allowedPathnames[0]}`,
    ...(multipath ? { routes: allowedPathnames.slice(1) } : {}) },
  scope: { mode: 'staging', allowedOrigins: ['https://staging.example.com'],
    allowedPaths: allowedPathnames, maxPages: allowedPathnames.length,
    maxDepth: 0, maxRequests: 100,
    maxBytes: 2_000_000, maxDurationMs: 180_000 },
  auditors: ['security'], browsers: ['chromium'],
  viewports: [{ width: 375, height: 812 }], evidence: { screenshots: 'never' },
}), { format: 'json' }).config;
const approval = ApprovalRecord.parse({
  approvalId: `t31-smoke-${suffix}`, project: 'owerva-fixture', operator: 'local-test',
  permissionReference: 'T31-LOCAL-SMOKE', permissionBasis: 'written-authorization',
  domainOwnershipOnly: false, environment: 'staging',
  allowedOrigins: ['https://staging.example.com'], allowedPaths: allowedPathnames,
  allowedModes: ['active-scan'], allowedMethods: ['GET', 'HEAD', 'POST', 'OPTIONS'],
  limits: { maxRequestsPerSecond: 100, maxRequests: 100, maxDurationMs: 180_000,
    maxPages: allowedPathnames.length, maxBytes: 2_000_000 }, permittedTestAccountRefs: [],
  issuedAt: new Date(now - 60_000).toISOString(),
  expiresAt: new Date(now + 600_000).toISOString(), revoked: false,
  reviewer: { reviewerId: 'fixture-review', status: 'approved',
    reviewedAt: new Date(now - 30_000).toISOString(),
    writtenApprovalRef: 'T31-LOCAL-SMOKE', approvedModes: ['active-scan'],
    approvedEgress: true },
});
const job = new WorkerBroker().prepareJob({
  jobId: `job-zap-active-${suffix}`, runId: `run-zap-active-${suffix}`,
  workerType: 'browser', config, approval, requestedMode: 'active-scan',
  deeperScanningEnabled: true, requiresExternalEgress: true,
  ceilings: { cpus: 1, memoryMb: 1024, pidsLimit: 256,
    timeoutMs: 180_000, scratchLimitMb: 128 },
});
const openssl = process.env.OWERVA_OPENSSL ||
  (existsSync('C:/Program Files/Git/usr/bin/openssl.exe')
    ? 'C:/Program Files/Git/usr/bin/openssl.exe' : 'openssl');
let scannerNetworkCreated = false;
let brokerNetworkCreated = false;
let zapContainer;
let output;

function command(program, args, timeout = 30_000) {
  const result = spawnSync(program, args, { encoding: 'utf8', timeout });
  if (result.status !== 0)
    throw new Error(`${path.basename(program)} ${args[0]} failed: ${(result.stderr || result.stdout).slice(0, 300)}`);
  return result.stdout.trim();
}

try {
  command(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=staging.example.com', '-addext', 'subjectAltName=DNS:staging.example.com',
    '-keyout', path.join(scratch, 'active-proxy.key'),
    '-out', path.join(scratch, 'active-proxy.crt')]);
  await writeFile(path.join(scratch, 'active-proxy-registration.json'), JSON.stringify({
    targetOrigin: 'https://staging.example.com', brokerUrl: `http://${broker}:8443`,
    allowedPathnames, jobId: `job-zap-active-${suffix}` }), { mode: 0o600 });
  await writeFile(path.join(scratch, 'token'), token, { mode: 0o600 });
  await writeFile(path.join(scratch, 'broker-registration.json'), JSON.stringify({
    job, liveApproval: approval,
    tokenSha256: createHash('sha256').update(token).digest('hex'),
  }), { mode: 0o600 });
  const brokerFixture = `import {readFile} from 'node:fs/promises';
    import {createEgressBroker} from '/app/dist/index.js';
    const broker=createEgressBroker({
      loadRegistration:async()=>JSON.parse(await readFile('/run/owerva/broker-registration.json','utf8')),
      resolver:async()=>[{address:'93.184.215.14',family:4}],
      transport:async req=>{console.log('forwarded:'+req.url.pathname);return {status:200,
        headers:{'content-type':'text/html'},
        body:Buffer.from('<html><body>fixture</body></html>')}}});
    broker.listen(8443,'0.0.0.0')`;
  await writeFile(path.join(scratch, 'broker-test-main.mjs'), brokerFixture, { mode: 0o600 });
  command('podman', ['network', 'create', '--internal', scannerNetwork]);
  scannerNetworkCreated = true;
  command('podman', ['network', 'create', '--internal', brokerNetwork]);
  brokerNetworkCreated = true;
  command('podman', ['run', '-d', '--name', broker, '--network', brokerNetwork,
    '--read-only', '--user=65532:65532', '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true', '--cpus=1', '--memory=256m',
    '--mount', `type=bind,source=${scratch},target=/run/owerva,readonly`,
    '--entrypoint', 'node', 'localhost/owerva-egress-broker:local',
    '/run/owerva/broker-test-main.mjs']);
  command('podman', ['run', '-d', '--name', proxy, '--network', scannerNetwork,
    '--network-alias=staging.example.com', '--read-only', '--user=65532:65532',
    '--cap-drop=ALL', '--cap-add=NET_BIND_SERVICE',
    '--security-opt=no-new-privileges:true', '--cpus=1', '--memory=128m',
    '--pids-limit=64', '--mount', `type=bind,source=${scratch},target=/run/owerva,readonly`,
    'localhost/owerva-zap-active-proxy:local']);
  command('podman', ['network', 'connect', brokerNetwork, proxy]);
  const probe = `const https=require('https');https.get('https://staging.example.com${allowedPathnames[0]}',
    {rejectUnauthorized:false},r=>{let s='';r.on('data',x=>s+=x);r.on('end',()=>{
    console.log(JSON.stringify({status:r.statusCode,body:s}));
    process.exit(r.statusCode===200&&s==='<html><body>fixture</body></html>'?0:1)})}).on('error',e=>{console.error(e.code);process.exit(2)})`;
  let response;
  let lastProbe;
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const result = spawnSync('podman', ['run', '--rm', '--network', scannerNetwork,
      'docker.io/library/node:22.20.0-bookworm-slim', 'node', '-e', probe],
    { encoding: 'utf8', timeout: 15_000 });
    lastProbe = { exitCode: result.status, stdout: result.stdout?.slice(-300),
      stderr: result.stderr?.slice(-300) };
    if (result.status === 0) { response = JSON.parse(result.stdout.trim()); break; }
  }
  if (!response) {
    const proxyLog = spawnSync('podman', ['logs', proxy], { encoding: 'utf8' });
    const brokerLog = spawnSync('podman', ['logs', broker], { encoding: 'utf8' });
    throw new Error(`Internal HTTPS proxy readiness failed: ${JSON.stringify({
      lastProbe, proxyLog: proxyLog.stderr?.slice(-500),
      brokerLog: brokerLog.stderr?.slice(-500) })}`);
  }
  const direct = spawnSync('podman', ['run', '--rm', '--network', scannerNetwork,
    'docker.io/library/node:22.20.0-bookworm-slim', 'node', '-e',
    `const s=require('net').connect(80,'1.1.1.1');s.setTimeout(2000);s.on('connect',()=>process.exit(0));
      s.on('error',()=>process.exit(1));s.on('timeout',()=>process.exit(1))`],
  { encoding: 'utf8', timeout: 15_000 });
  if (direct.status === 0) throw new Error('Internal network unexpectedly reached a public IP');
  const plan = translateZapPlan({ config, approval, requestedMode: 'active-scan',
    deeperScanningEnabled: true, requiresExternalEgress: true,
    reportDir: '/zap/wrk' });
  if (!plan.allowed || !plan.activeScanIncluded)
    throw new Error('Synthetic active plan was denied');
  await writeFile(path.join(scratch, 'zap-plan.yaml'), plan.yaml);
  const spec = buildZapInvocationSpec({ runtime: 'podman',
    jobId: `job-zap-active-${suffix}`, scratchDir: scratch,
    networkName: scannerNetwork, planResult: plan,
    ceilings: { cpus: 1, memoryMb: 1024, pidsLimit: 256,
      timeoutMs: 180_000, scratchLimitMb: 128 } });
  zapContainer = spec.containerName;
  const scan = await runRestrictedChildProcess({ executable: spec.executable,
    args: spec.args, cwd: scratch, timeoutMs: 180_000,
    containerName: spec.containerName, containerRuntime: 'podman' });
  const brokerLog = command('podman', ['logs', broker]);
  const proxyLog = command('podman', ['logs', proxy]);
  const proxyDenialReasons = {};
  for (const line of proxyLog.split(/\r?\n/)) {
    if (!line.startsWith('owerva-active-proxy-denied:')) continue;
    const reason = line.slice('owerva-active-proxy-denied:'.length);
    proxyDenialReasons[reason] = (proxyDenialReasons[reason] ?? 0) + 1;
  }
  const forwardedPaths = brokerLog.split(/\r?\n/)
    .filter(line => line.startsWith('forwarded:'))
    .map(line => line.slice('forwarded:'.length));
  const forwarded = forwardedPaths.length;
  const reportBytes = existsSync(spec.reportFilePath) ? await readFile(spec.reportFilePath) : undefined;
  const parsed = reportBytes && scan.exitCode === 0 && !scan.timedOut
    ? parseZapReport({ runId: `run-zap-active-${suffix}`,
      targetId: config.target.baseUrl,
      environment: { browser: 'chromium', viewport: config.viewports[0] },
      evidenceIds: [], rawReport: JSON.parse(reportBytes.toString('utf8')) })
    : undefined;
  output = { brokerImplementation: 'real-code-fixture-transport',
    fixturePaths: allowedPathnames,
    proxyResponse: response, directPublicBlocked: true,
    scannerNetworkInternal: true, brokerNetworkInternal: true,
    zapExitCode: scan.exitCode, zapTimedOut: scan.timedOut,
    zapForwardedRequests: forwarded,
    forwardedPathCounts: Object.fromEntries(allowedPathnames.map(p => [p,
      forwardedPaths.filter(seen => seen === p).length])),
    proxyDenialReasons,
    zapReportWritten: Boolean(reportBytes),
    ...(reportBytes ? { reportSha256: createHash('sha256').update(reportBytes).digest('hex') } : {}),
    ...(parsed ? { zapVersion: parsed.zapVersion, normalizedResults: parsed.results.length,
      observationsRequiringReview: parsed.findings.length } : {}) };
  if (forwarded < 2) throw new Error('ZAP did not send active requests through the internal proxy');
  if (allowedPathnames.some(p => !forwardedPaths.includes(p)))
    throw new Error('ZAP did not reach every approved fixture path');
} finally {
  if (zapContainer)
    spawnSync('podman', ['rm', '-f', zapContainer], { encoding: 'utf8', timeout: 30_000 });
  spawnSync('podman', ['rm', '-f', proxy, broker], { encoding: 'utf8', timeout: 30_000 });
  if (brokerNetworkCreated)
    spawnSync('podman', ['network', 'rm', brokerNetwork], { encoding: 'utf8', timeout: 30_000 });
  if (scannerNetworkCreated)
    spawnSync('podman', ['network', 'rm', scannerNetwork], { encoding: 'utf8', timeout: 30_000 });
  if (path.resolve(path.dirname(scratch)) === artifactRoot &&
      path.resolve(scratch).startsWith(`${artifactRoot}${path.sep}`))
    await rm(scratch, { recursive: true, force: true });
}
if (output) {
  const containers = command('podman', ['ps', '-a', '--format', '{{.Names}}']);
  const networks = command('podman', ['network', 'ls', '--format', '{{.Name}}']);
  const cleanupCompleted = !containers.includes(suffix) && !networks.includes(suffix);
  const saved = { ...output, cleanupCompleted };
  const outputPath = path.join(artifactRoot, `t31-active-proxy-smoke-${suffix}.json`);
  await writeFile(outputPath, JSON.stringify(saved, null, 2), { flag: 'wx', mode: 0o600 });
  console.log(JSON.stringify({ outputPath, ...saved }));
  if (!cleanupCompleted) process.exitCode = 1;
}
