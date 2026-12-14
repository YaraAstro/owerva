import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { translateZapPlan } from '../packages/adapters/zap/dist/index.js';
import { loadConfigFromString } from '../packages/config/dist/index.js';
import { ApprovalRecord } from '../packages/schema/dist/index.js';

const origin = 'https://staging.example.com';
const paths = ['/', '/collection', '/contact'];
const config = loadConfigFromString(JSON.stringify({
  version: 1, profile: 'standard',
  target: { baseUrl: `${origin}/`, routes: paths.slice(1) },
  scope: { mode: 'staging', allowedOrigins: [origin], allowedPaths: paths,
    maxPages: 3, maxDepth: 0, maxRequests: 300,
    maxBytes: 20_000_000, maxDurationMs: 300_000 },
}), { format: 'json' }).config;
const now = Date.now();
const approval = ApprovalRecord.parse({
  approvalId: 't31-offline-multipath-fixture', project: 'owerva-fixture',
  operator: 'local-test', permissionReference: 'OFFLINE-PLAN-CHECK',
  permissionBasis: 'lab-fixture-policy', domainOwnershipOnly: false,
  environment: 'staging', allowedOrigins: [origin], allowedPaths: paths,
  allowedModes: ['active-scan'], allowedMethods: ['GET', 'POST'],
  limits: { maxRequestsPerSecond: 5, maxRequests: 300,
    maxDurationMs: 300_000, maxPages: 3, maxBytes: 20_000_000 },
  permittedTestAccountRefs: [],
  issuedAt: new Date(now - 60_000).toISOString(),
  expiresAt: new Date(now + 600_000).toISOString(), revoked: false,
  reviewer: { reviewerId: 'fixture-reviewer', status: 'approved',
    reviewedAt: new Date(now - 30_000).toISOString(),
    writtenApprovalRef: 'OFFLINE-PLAN-CHECK',
    approvedModes: ['active-scan'], approvedEgress: true },
});
const plan = translateZapPlan({ config, approval, requestedMode: 'active-scan',
  deeperScanningEnabled: true, requiresExternalEgress: true,
  reportDir: '/zap/wrk' });
if (!plan.allowed) throw new Error(`Offline plan denied: ${plan.code}`);
const artifactRoot = path.resolve('artifacts');
await mkdir(artifactRoot, { recursive: true });
const file = path.join(artifactRoot, 't31-active-multipath-fixture-plan.yaml');
await writeFile(file, plan.yaml);
process.stdout.write(JSON.stringify({ fixtureOnly: true, file, paths }) + '\n');
