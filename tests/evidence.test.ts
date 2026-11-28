import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { EvidenceStore, readEvidence } from '../packages/evidence/dist/index.js';

const tempDirs: string[] = [];

afterEach(async () => {
  await Promise.all(
    tempDirs.splice(0).map((dir) => rm(dir, { recursive: true, force: true })),
  );
});

async function makeTempDir() {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-evidence-'));
  tempDirs.push(dir);
  return dir;
}

describe('evidence store and reader', () => {
  it('derives internal storage keys, redacts sensitive values, and verifies SHA-256 on read', async () => {
    const runRoot = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-ev-1', runRoot });

    const ev = await store.put({
      kind: 'network-log',
      mime: 'application/json',
      content: JSON.stringify({
        url: 'http://127.0.0.1:4173/headers',
        authorization: 'Bearer super-secret-jwt',
        cookie: 'session=secret-cookie-value',
        note: 'Authorization: Bearer another-secret',
      }),
      source: 'test',
      sourceVersion: '1.0.0',
      hint: '../../etc/passwd',
    });

    // Never trusts supplied path traversal in hint
    expect(ev.relativeKey.startsWith('evidence/network-log/')).toBe(true);
    expect(ev.relativeKey).not.toContain('..');
    expect(ev.redactionStatus).toBe('redacted');

    const readBack = await readEvidence(runRoot, ev);
    expect(readBack.ok).toBe(true);
    if (readBack.ok) {
      expect(readBack.status).toBe('redacted');
      const text = readBack.bytes.toString('utf8');
      expect(text).not.toContain('super-secret-jwt');
      expect(text).not.toContain('secret-cookie-value');
      expect(text).not.toContain('another-secret');
      expect(text).toContain('[REDACTED]');
    }
  });

  it('rejects private key material, unsupported MIME, and oversized payloads', async () => {
    const runRoot = await makeTempDir();
    const store = new EvidenceStore({
      runId: 'run-ev-2',
      runRoot,
      maxBytes: 64,
    });

    await expect(
      store.put({
        kind: 'console-log',
        mime: 'text/plain',
        content: '-----BEGIN RSA PRIVATE KEY-----\nABC\n-----END RSA PRIVATE KEY-----',
        source: 'test',
        sourceVersion: '1.0.0',
      }),
    ).rejects.toThrow(/private key/i);

    await expect(
      store.put({
        kind: 'screenshot',
        mime: 'application/json',
        content: '{}',
        source: 'test',
        sourceVersion: '1.0.0',
      }),
    ).rejects.toThrow(/Unsupported MIME/i);

    await expect(
      store.put({
        kind: 'console-log',
        mime: 'text/plain',
        content: 'x'.repeat(100),
        source: 'test',
        sourceVersion: '1.0.0',
      }),
    ).rejects.toThrow(/exceeds maximum size/i);
  });

  it('detects missing artifacts, content corruption, and rejects path traversal and symlinks', async () => {
    const runRoot = await makeTempDir();
    const store = new EvidenceStore({ runId: 'run-ev-3', runRoot });

    const ev = await store.put({
      kind: 'console-log',
      mime: 'text/plain',
      content: 'hello world',
      source: 'test',
      sourceVersion: '1.0.0',
    });

    // Traversal rejected
    const traversal = await readEvidence(runRoot, {
      ...ev,
      relativeKey: 'evidence/../secret.txt',
    });
    expect(traversal.ok).toBe(false);
    if (!traversal.ok) {
      expect(traversal.status).toBe('rejected');
    }

    // Content corruption detected
    const fullPath = path.join(runRoot, ev.relativeKey);
    await writeFile(fullPath, 'tampered!!', 'utf8');
    const corrupt = await readEvidence(runRoot, ev);
    expect(corrupt.ok).toBe(false);
    if (!corrupt.ok) {
      expect(corrupt.status).toBe('corrupt');
    }

    // Missing artifact reported honestly
    const missing = await readEvidence(runRoot, {
      ...ev,
      relativeKey: 'evidence/console-log/does-not-exist.txt',
    });
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.status).toBe('missing');
    }

    // Symlink rejected (skip symlink creation if OS denies unprivileged symlink)
    const outsideFile = path.join(runRoot, '..', `outside-${Date.now()}.txt`);
    await writeFile(outsideFile, 'outside-secret', 'utf8');
    const linkKey = 'evidence/console-log/symlink.txt';
    let symlinkCreated = false;
    try {
      await symlink(outsideFile, path.join(runRoot, linkKey));
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows without Developer Mode may disallow symlinks
    }
    if (symlinkCreated) {
      const symRes = await readEvidence(runRoot, {
        ...ev,
        relativeKey: linkKey,
      });
      expect(symRes.ok).toBe(false);
      if (!symRes.ok) {
        expect(symRes.status).toBe('rejected');
      }
    }
    await rm(outsideFile, { force: true });
  });
});
