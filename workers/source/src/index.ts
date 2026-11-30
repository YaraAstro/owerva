import { lstat, readdir } from "node:fs/promises";
import path from "node:path";
import {
  runWorkerProcess,
  validateSourceSnapshotPath,
  type RunWorkerProcessOptions,
  type WorkerHandler,
} from "@owerva/core";
import { AuditResult, type WorkerResultEnvelope } from "@owerva/schema";

const EXCLUDED_DIRS = new Set([".git", "node_modules", "dist", ".next"]);
const EXCLUDED_SECRET_FILES = new Set([
  ".env",
  ".env.local",
  ".env.production",
  "id_rsa",
  "id_ed25519",
]);
const EXCLUDED_SECRET_EXTS = new Set([".pem", ".key", ".p12", ".pfx"]);

export interface SourceWorkerOptions {
  readonly allowedSnapshotRoot?: string;
}

async function collectApprovedSourceFiles(
  rootDir: string,
  allowedExtensions: ReadonlySet<string>,
  maxBytes: number,
  signal: AbortSignal,
): Promise<{
  readonly files: readonly string[];
  readonly totalBytes: number;
  readonly skippedCredentials: number;
  readonly rejectedSymlinks: number;
}> {
  const files: string[] = [];
  let totalBytes = 0;
  let skippedCredentials = 0;
  let rejectedSymlinks = 0;

  async function walk(currentDir: string): Promise<void> {
    if (signal.aborted) {
      throw new Error("Source inspection cancelled");
    }
    const entries = await readdir(currentDir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      const stat = await lstat(fullPath);
      if (stat.isSymbolicLink()) {
        rejectedSymlinks += 1;
        continue;
      }
      if (stat.isDirectory()) {
        if (EXCLUDED_DIRS.has(entry.name)) {
          continue;
        }
        await walk(fullPath);
        continue;
      }
      const ext = path.extname(entry.name).toLowerCase();
      if (
        EXCLUDED_SECRET_FILES.has(entry.name.toLowerCase()) ||
        EXCLUDED_SECRET_EXTS.has(ext)
      ) {
        skippedCredentials += 1;
        continue;
      }
      if (!allowedExtensions.has(ext)) {
        continue;
      }
      if (totalBytes + stat.size > maxBytes) {
        throw new Error(
          `Source snapshot exceeds maxBytes limit (${totalBytes + stat.size} > ${maxBytes})`,
        );
      }
      totalBytes += stat.size;
      files.push(path.relative(rootDir, fullPath).replace(/\\/g, "/"));
    }
  }

  await walk(rootDir);
  return { files, totalBytes, skippedCredentials, rejectedSymlinks };
}

export function createSourceWorkerHandler(
  workerOptions: SourceWorkerOptions = {},
): WorkerHandler {
  return {
    workerType: "source",
    version: "0.1.0",

    async execute(ctx) {
      const target = ctx.job.sourceTarget;
      if (!target) {
        throw new Error("Missing sourceTarget on source worker job");
      }

      const validatedRoot = await validateSourceSnapshotPath(
        target.snapshotPath,
        workerOptions.allowedSnapshotRoot,
      );

      const allowedExts = new Set(
        target.allowedExtensions.map((ext) => ext.toLowerCase()),
      );
      const summary = await collectApprovedSourceFiles(
        validatedRoot,
        allowedExts,
        target.maxBytes,
        ctx.signal,
      );

      const browser = ctx.job.config.browsers[0] ?? "chromium";
      const viewport = ctx.job.config.viewports[0] ?? {
        width: 375,
        height: 812,
      };

      const ev = await ctx.evidenceStore.put({
        kind: "metrics",
        mime: "application/json",
        content: JSON.stringify({
          revision: target.revision,
          fileCount: summary.files.length,
          totalBytes: summary.totalBytes,
          skippedCredentials: summary.skippedCredentials,
          rejectedSymlinks: summary.rejectedSymlinks,
          buildScriptsExecuted: false,
        }),
        source: "worker-source",
        sourceVersion: "0.1.0",
        hint: "source-inventory",
      });

      return AuditResult.parse({
        runId: ctx.job.runId,
        results: [
          {
            ruleId: "worker.source.snapshot-intake",
            ruleVersion: "1.0.0",
            targetId: target.revision,
            outcome: "passed",
            evidenceIds: [ev.id],
          },
        ],
        findings: [],
        coverage: [
          {
            targetId: target.revision,
            ruleId: "worker.source.snapshot-intake",
            environment: { browser, viewport },
            planned: true,
            outcome: "passed",
          },
        ],
        artifacts: [ev],
      });
    },
  };
}

export async function runSourceWorkerJob(
  options: RunWorkerProcessOptions,
  workerOptions: SourceWorkerOptions = {},
): Promise<WorkerResultEnvelope> {
  return runWorkerProcess(createSourceWorkerHandler(workerOptions), options);
}
