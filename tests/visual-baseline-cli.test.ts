import { execFileSync } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { createPendingBaseline } from '../packages/auditors/visual/dist/index.js';
import { VisualBaseline } from '../packages/schema/dist/index.js';

describe('visual baseline review CLI', () => {
  it('requires a matching candidate image and records separate approve/reject decisions', async () => {
    const dir = await mkdtemp(path.join(os.tmpdir(), 'owerva-visual-review-'));
    try {
      const image = Buffer.from('fixture-image-bytes');
      const pending = createPendingBaseline({
        baselineId: 'fixture-candidate', approvedRunId: 'fixture-run', target: 'http://127.0.0.1:4173/visual-clean',
        scenario: 'default', state: 'default', browser: 'chromium', browserVersion: 'fixture',
        viewport: { width: 800, height: 600 }, captureBuffer: image,
      });
      const candidatePath = path.join(dir, 'candidate.json');
      const imagePath = path.join(dir, 'candidate.png');
      await writeFile(candidatePath, JSON.stringify(pending));
      await writeFile(imagePath, image);
      const cli = path.resolve('apps/cli/dist/index.js');
      const run = (decision: string, output: string) => execFileSync(process.execPath, [
        cli, 'visual-baseline-review', candidatePath, '--image', imagePath,
        '--decision', decision, '--actor', 'fixture-owner', '--reason', 'Reviewed fixture screenshot', '--output', output,
      ], { encoding: 'utf8' });
      const approvedPath = path.join(dir, 'approved.json');
      run('approve', approvedPath);
      const approved = VisualBaseline.parse(JSON.parse(await readFile(approvedPath, 'utf8')));
      expect(approved.approval.status).toBe('approved');
      expect(approved.approval.history[0]?.actor).toBe('fixture-owner');
      const rejectedPath = path.join(dir, 'rejected.json');
      run('reject', rejectedPath);
      const rejected = VisualBaseline.parse(JSON.parse(await readFile(rejectedPath, 'utf8')));
      expect(rejected.approval.status).toBe('rejected');
      await writeFile(imagePath, Buffer.from('wrong-image'));
      expect(() => run('approve', path.join(dir, 'invalid.json'))).toThrow();
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 20_000);
});
