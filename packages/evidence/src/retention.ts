import { chmod, lstat, readdir, rm } from "node:fs/promises";
import path from "node:path";

export interface ArtifactRetentionPolicy {
  readonly artifactsRoot: string;
  readonly maxAgeMs: number;
}

export interface RetentionCleanupResult {
  readonly deletedRunIds: readonly string[];
  readonly skippedEntries: readonly string[];
}

/**
 * Restricts directory (0700) and file (0600) permissions on POSIX hosts.
 */
export async function restrictArtifactAccess(rootPath: string): Promise<void> {
  const resolved = path.resolve(rootPath);
  const info = await lstat(resolved);
  if (info.isSymbolicLink()) {
    throw new Error(`Refusing to modify permissions on symlink '${resolved}'`);
  }

  try {
    await chmod(resolved, info.isDirectory() ? 0o700 : 0o600);
  } catch {
    return;
  }

  if (!info.isDirectory()) {
    return;
  }

  const entries = await readdir(resolved, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    await restrictArtifactAccess(path.join(resolved, entry.name));
  }
}

/**
 * Safely deletes a single run artifact directory inside artifactsRoot.
 */
export async function deleteRunArtifacts(
  artifactsRoot: string,
  runId: string,
): Promise<boolean> {
  if (
    !runId ||
    runId.includes("/") ||
    runId.includes("\\") ||
    runId.includes("..")
  ) {
    throw new Error(`Invalid runId '${runId}' for artifact deletion`);
  }

  const resolvedRoot = path.resolve(artifactsRoot);
  const candidate = path.resolve(resolvedRoot, runId);
  const rootWithSep = resolvedRoot.endsWith(path.sep)
    ? resolvedRoot
    : `${resolvedRoot}${path.sep}`;

  if (!candidate.startsWith(rootWithSep)) {
    throw new Error(`Artifact deletion path escaped root: '${runId}'`);
  }

  try {
    const stat = await lstat(candidate);
    if (stat.isSymbolicLink()) {
      throw new Error(
        `Refusing to follow symlink during artifact cleanup: '${runId}'`,
      );
    }
    await rm(candidate, { recursive: true, force: true });
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT") {
      return false;
    }
    throw err;
  }
}

/**
 * Purges expired run directories older than policy.maxAgeMs.
 */
export async function purgeExpiredArtifacts(
  policy: ArtifactRetentionPolicy,
  now: Date = new Date(),
): Promise<RetentionCleanupResult> {
  if (!Number.isFinite(policy.maxAgeMs) || policy.maxAgeMs <= 0) {
    throw new Error("ArtifactRetentionPolicy maxAgeMs must be positive");
  }

  const resolvedRoot = path.resolve(policy.artifactsRoot);
  const deletedRunIds: string[] = [];
  const skippedEntries: string[] = [];

  let entries;
  try {
    entries = await readdir(resolvedRoot, { withFileTypes: true });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { deletedRunIds, skippedEntries };
    }
    throw err;
  }

  const cutoffMs = now.getTime() - policy.maxAgeMs;
  for (const entry of entries) {
    if (entry.isSymbolicLink() || !entry.isDirectory()) {
      skippedEntries.push(entry.name);
      continue;
    }
    const entryPath = path.join(resolvedRoot, entry.name);
    const stat = await lstat(entryPath);
    if (stat.mtimeMs <= cutoffMs) {
      await deleteRunArtifacts(resolvedRoot, entry.name);
      deletedRunIds.push(entry.name);
    } else {
      skippedEntries.push(entry.name);
    }
  }

  return { deletedRunIds, skippedEntries };
}
