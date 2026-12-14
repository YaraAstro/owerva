import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { ApprovalRecord, AuditConfig } from '../packages/schema/dist/index.js';

const origin = 'https://elandrofurntiture.netlify.app';
const now = Date.now();
const approvalId = `owner-t23-declared-${new Date(now).toISOString().replace(/\D/g, '').slice(0, 14)}`;
const config = AuditConfig.parse({
  version: 1, profile: 'quick', target: { baseUrl: `${origin}/` },
  scope: { mode: 'staging', allowedOrigins: [origin], allowedPaths: ['/'],
    maxPages: 1, maxDepth: 0, maxRequests: 100,
    maxDurationMs: 180_000, maxBytes: 10_000_000 },
  browsers: ['chromium'], viewports: [{ width: 375, height: 812 }],
  auditors: ['navigation', 'compatibility'],
  webFeaturesPolicy: {
    targetBrowsers: ['chromium', 'firefox', 'webkit'],
    declaredFeatureIds: ['color-mix', 'has', 'backdrop-filter'],
  },
  evidence: { screenshots: 'never' },
});
const approval = ApprovalRecord.parse({
  approvalId, project: 'owevra-v1-staging', operator: 'site-owner',
  permissionReference: 'CHAT-OWNER-T13-T32-PASSIVE-SCAN',
  permissionBasis: 'written-authorization', domainOwnershipOnly: false,
  environment: 'staging', allowedOrigins: [origin], allowedPaths: ['/'],
  allowedModes: ['passive'], allowedMethods: ['GET', 'HEAD', 'OPTIONS'],
  limits: { maxRequestsPerSecond: 5, maxRequests: 100,
    maxDurationMs: 180_000, maxPages: 1, maxBytes: 10_000_000 },
  permittedTestAccountRefs: [],
  issuedAt: new Date(now - 60_000).toISOString(),
  expiresAt: new Date(now + 3_600_000).toISOString(), revoked: false,
  reviewer: { reviewerId: 'pending-independent-review', status: 'pending',
    approvedModes: [], approvedEgress: false },
  temporaryOwnerApproval: {
    ownerId: 'site-owner', writtenApprovalRef: 'CHAT-OWNER-T13-T32-PASSIVE-SCAN',
    approvedAt: new Date(now - 60_000).toISOString(),
    expiresAt: new Date(now + 3_600_000).toISOString(),
    approvedModes: ['passive'], approvedEgress: true,
    reason: 'Bounded owner-authorized passive T23 feature-policy validation',
  },
});
const root = path.resolve('artifacts');
await mkdir(root, { recursive: true });
const configFile = path.join(root, 't23-declared-features-config.json');
const approvalFile = path.join(root, 't23-declared-features-approval.json');
await Promise.all([
  writeFile(configFile, JSON.stringify(config, null, 2)),
  writeFile(approvalFile, JSON.stringify(approval, null, 2)),
]);
process.stdout.write(JSON.stringify({ configFile, approvalFile, approvalId,
  passiveOnly: true, declaredFeatureIds: config.webFeaturesPolicy.declaredFeatureIds }) + '\n');
