import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { buildZapInvocationSpec, runRestrictedChildProcess, translateZapPlan } from
  '../packages/adapters/zap/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { ApprovalRecord } from '../packages/schema/dist/index.js';

const suffix = randomBytes(5).toString('hex');
const network = `ow_zap_active_internal_${suffix}`;
const broker = `ow_zap_active_broker_${suffix}`;
const proxy = `ow_zap_active_proxy_${suffix}`;
const artifactRoot = path.resolve('artifacts');
await mkdir(artifactRoot, { recursive: true });
const scratch = await mkdtemp(path.join(artifactRoot, '.active-proxy-smoke-'));
const token = randomBytes(32).toString('base64url');
const openssl = process.env.OWERVA_OPENSSL ||
  (existsSync('C:/Program Files/Git/usr/bin/openssl.exe')
    ? 'C:/Program Files/Git/usr/bin/openssl.exe' : 'openssl');
let networkCreated = false;
let zapContainer;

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
    jobId: `job-zap-active-${suffix}` }), { mode: 0o600 });
  await writeFile(path.join(scratch, 'token'), token, { mode: 0o600 });
  command('podman', ['network', 'create', '--internal', network]);
  networkCreated = true;
  const stub = `require('http').createServer(async(req,res)=>{const chunks=[];
    for await(const part of req)chunks.push(part);
    const body=JSON.parse(Buffer.concat(chunks).toString());
    const target=new URL(body.url);
    const ok=req.headers.authorization==='Bearer ${token}'&&
      body.jobId==='job-zap-active-${suffix}'&&
      ['GET','HEAD','POST','OPTIONS'].includes(body.method)&&
      target.origin==='https://staging.example.com'&&target.pathname==='/good';
    if(ok)console.log('forwarded');
    res.writeHead(ok?200:403,{'content-type':'application/json'});
    res.end(JSON.stringify(ok?{status:200,headers:{'content-type':'text/html'},
      bodyBase64:Buffer.from('<html><body>fixture</body></html>').toString('base64')}:{error:'denied'}));
    }).listen(8443,'0.0.0.0')`;
  command('podman', ['run', '-d', '--name', broker, '--network', network,
    '--read-only', '--user=65532:65532', '--cap-drop=ALL',
    '--security-opt=no-new-privileges:true', '--cpus=1', '--memory=128m',
    'docker.io/library/node:22.20.0-bookworm-slim', 'node', '-e', stub]);
  command('podman', ['run', '-d', '--name', proxy, '--network', network,
    '--network-alias=staging.example.com', '--read-only', '--user=65532:65532',
    '--cap-drop=ALL', '--cap-add=NET_BIND_SERVICE',
    '--security-opt=no-new-privileges:true', '--cpus=1', '--memory=128m',
    '--pids-limit=64', '--mount', `type=bind,source=${scratch},target=/run/owerva,readonly`,
    'localhost/owerva-zap-active-proxy:local']);
  const probe = `const https=require('https');https.get('https://staging.example.com/good',
    {rejectUnauthorized:false},r=>{let s='';r.on('data',x=>s+=x);r.on('end',()=>{
    console.log(JSON.stringify({status:r.statusCode,body:s}));
    process.exit(r.statusCode===200&&s==='<html><body>fixture</body></html>'?0:1)})}).on('error',()=>process.exit(2))`;
  let response;
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const result = spawnSync('podman', ['run', '--rm', '--network', network,
      'docker.io/library/node:22.20.0-bookworm-slim', 'node', '-e', probe],
    { encoding: 'utf8', timeout: 15_000 });
    if (result.status === 0) { response = JSON.parse(result.stdout.trim()); break; }
  }
  if (!response) throw new Error('Internal HTTPS proxy did not return the brokered fixture response');
  const direct = spawnSync('podman', ['run', '--rm', '--network', network,
    'docker.io/library/node:22.20.0-bookworm-slim', 'node', '-e',
    `const s=require('net').connect(80,'1.1.1.1');s.setTimeout(2000);s.on('connect',()=>process.exit(0));
      s.on('error',()=>process.exit(1));s.on('timeout',()=>process.exit(1))`],
  { encoding: 'utf8', timeout: 15_000 });
  if (direct.status === 0) throw new Error('Internal network unexpectedly reached a public IP');
  const now = Date.now();
  const config = loadConfigFromString(JSON.stringify({ version: 1, profile: 'standard',
    target: { baseUrl: 'https://staging.example.com/good' },
    scope: { mode: 'staging', allowedOrigins: ['https://staging.example.com'],
      allowedPaths: ['/good'], maxPages: 1, maxDepth: 0, maxRequests: 100,
      maxBytes: 2_000_000, maxDurationMs: 90_000 },
    auditors: ['security'], browsers: ['chromium'],
    viewports: [{ width: 375, height: 812 }], evidence: { screenshots: 'never' },
  }), { format: 'json' }).config;
  const approval = ApprovalRecord.parse({
    approvalId: `t31-smoke-${suffix}`, project: 'owerva-fixture', operator: 'local-test',
    permissionReference: 'T31-LOCAL-SMOKE', permissionBasis: 'written-authorization',
    domainOwnershipOnly: false, environment: 'staging',
    allowedOrigins: ['https://staging.example.com'], allowedPaths: ['/good'],
    allowedModes: ['active-scan'], allowedMethods: ['GET', 'HEAD', 'POST', 'OPTIONS'],
    limits: { maxRequestsPerSecond: 20, maxRequests: 100, maxDurationMs: 90_000,
      maxPages: 1, maxBytes: 2_000_000 }, permittedTestAccountRefs: [],
    issuedAt: new Date(now - 60_000).toISOString(),
    expiresAt: new Date(now + 600_000).toISOString(), revoked: false,
    reviewer: { reviewerId: 'fixture-review', status: 'approved',
      reviewedAt: new Date(now - 30_000).toISOString(),
      writtenApprovalRef: 'T31-LOCAL-SMOKE', approvedModes: ['active-scan'],
      approvedEgress: true },
  });
  const plan = translateZapPlan({ config, approval, requestedMode: 'active-scan',
    deeperScanningEnabled: true, requiresExternalEgress: true,
    reportDir: '/zap/wrk' });
  if (!plan.allowed || !plan.activeScanIncluded)
    throw new Error('Synthetic active plan was denied');
  await writeFile(path.join(scratch, 'zap-plan.yaml'), plan.yaml);
  const spec = buildZapInvocationSpec({ runtime: 'podman',
    jobId: `job-zap-active-${suffix}`, scratchDir: scratch,
    networkName: network, planResult: plan,
    ceilings: { cpus: 1, memoryMb: 1024, pidsLimit: 256,
      timeoutMs: 90_000, scratchLimitMb: 128 } });
  zapContainer = spec.containerName;
  const scan = await runRestrictedChildProcess({ executable: spec.executable,
    args: spec.args, cwd: scratch, timeoutMs: 90_000,
    containerName: spec.containerName, containerRuntime: 'podman' });
  const brokerLog = command('podman', ['logs', broker]);
  const forwarded = brokerLog.split(/\r?\n/).filter(line => line === 'forwarded').length;
  const output = { proxyResponse: response, directPublicBlocked: true,
    networkInternal: true, zapExitCode: scan.exitCode, zapTimedOut: scan.timedOut,
    zapForwardedRequests: forwarded,
    zapReportWritten: existsSync(spec.reportFilePath) };
  console.log(JSON.stringify(output));
  if (forwarded < 2) throw new Error('ZAP did not send active requests through the internal proxy');
} finally {
  if (zapContainer)
    spawnSync('podman', ['rm', '-f', zapContainer], { encoding: 'utf8', timeout: 30_000 });
  spawnSync('podman', ['rm', '-f', proxy, broker], { encoding: 'utf8', timeout: 30_000 });
  if (networkCreated)
    spawnSync('podman', ['network', 'rm', network], { encoding: 'utf8', timeout: 30_000 });
  if (path.resolve(path.dirname(scratch)) === artifactRoot &&
      path.resolve(scratch).startsWith(`${artifactRoot}${path.sep}`))
    await rm(scratch, { recursive: true, force: true });
}
