import { lstat, mkdir, mkdtemp, realpath, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {
  EvidenceStore,
  redactSensitiveEvidence,
  type ActiveSecretLease,
  type SecretLeakIncident,
} from "@owerva/evidence";
import {
  AuditResult,
  WorkerHeartbeat,
  WorkerJobPayload,
  WorkerResultEnvelope,
  type ApprovalRecord,
  type ApprovalSnapshot,
  type AuditConfig,
  type WorkerHeartbeatState,
  type WorkerType,
} from "@owerva/schema";
import {
  BudgetTracker,
  createApprovalSnapshot,
  createScopePolicy,
  evaluateApproval,
  evaluateScopePolicy,
  type ScopePolicy,
  type ScopePolicyOptions,
} from "@owerva/scope";
import {
  assertNoPayloadSecrets,
  assertNoSecretCliArgs,
  WorkerSecretBroker,
  type SecretProvider,
  type WorkerSecretInjector,
} from "./secrets.js";

export const PINNED_WORKER_IMAGES: Readonly<Record<WorkerType, string>> = {
  browser: "mcr.microsoft.com/playwright:v1.65.1-noble",
  security: "docker.io/library/node:22.20.0-bookworm-slim",
  source: "docker.io/library/node:22.20.0-bookworm-slim",
};

const FORBIDDEN_MOUNT_SUBSTRINGS = [
  "docker.sock",
  "podman.sock",
  "/var/run/",
  "/etc/",
  "/root",
  ".ssh",
  ".aws",
  ".gnupg",
];

const FORBIDDEN_NETWORK_NAMES = new Set([
  "host",
  "mgmt_net",
  "management",
  "db_net",
  "queue_net",
]);

export interface WorkerContainerSpecOptions {
  readonly runtime?: "podman" | "docker";
  readonly job: WorkerJobPayload;
  readonly scratchHostDir: string;
  readonly networkName?: string;
  readonly egressBrokerUrl?: string;
  readonly imageOverride?: string;
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
}

export interface WorkerContainerSpec {
  readonly runtime: "podman" | "docker";
  readonly image: string;
  readonly args: readonly string[];
  readonly networkMode: string;
  readonly nonRootUser: string;
}

function assertSafeMountPath(hostPath: string, label: string): void {
  const normalized = hostPath.replace(/\\/g, "/").toLowerCase();
  if (
    normalized === "/" ||
    /^[a-z]:\/?$/.test(normalized) ||
    normalized.includes("..")
  ) {
    throw new Error(
      `Rejected broad or traversing ${label} mount '${hostPath}'`,
    );
  }
  for (const forbidden of FORBIDDEN_MOUNT_SUBSTRINGS) {
    if (normalized.includes(forbidden)) {
      throw new Error(
        `Rejected forbidden ${label} mount '${hostPath}' (matched '${forbidden}')`,
      );
    }
  }
}

/**
 * Builds an OCI-portable Podman/Docker invocation argument array without shell interpolation.
 * Enforces non-root execution, dropped capabilities, read-only rootfs, bounded resources,
 * isolated networking, and strict mount validation.
 */
export function buildWorkerContainerSpec(
  options: WorkerContainerSpecOptions,
): WorkerContainerSpec {
  const runtime = options.runtime ?? "podman";
  const job = WorkerJobPayload.parse(options.job);
  assertNoPayloadSecrets(job, "workerJob");

  const approvalCheck = evaluateApproval({
    approval: job.approvalSnapshot,
    targetUrl: job.config.target.baseUrl,
    environment: job.config.scope.mode,
    requestedMode: job.requestedMode,
    authenticated: job.requestedTestAccountRef !== undefined,
    ...(job.requestedTestAccountRef !== undefined
      ? { requestedTestAccountRef: job.requestedTestAccountRef }
      : {}),
    deeperScanningEnabled: job.deeperScanningEnabled ?? false,
    requiresExternalEgress: job.requiresExternalEgress,
    ...(options.lookupLiveApproval
      ? { lookupLiveApproval: options.lookupLiveApproval }
      : {}),
  });

  if (!approvalCheck.allowed) {
    throw new Error(
      `Refused worker container launch (${approvalCheck.code}): ${approvalCheck.reason}`,
    );
  }

  assertSafeMountPath(options.scratchHostDir, "scratch");

  const requestedNetwork =
    job.workerType === "source"
      ? "none"
      : (options.networkName ?? "untrusted_exec_net");
  if (FORBIDDEN_NETWORK_NAMES.has(requestedNetwork.toLowerCase())) {
    throw new Error(
      `Forbidden worker network '${requestedNetwork}': workers cannot join host or management/DB/queue networks`,
    );
  }

  const image = options.imageOverride ?? PINNED_WORKER_IMAGES[job.workerType];
  const nonRootUser = job.workerType === "browser" ? "pwuser" : "65532:65532";

  const args: string[] = [
    "run",
    "--rm",
    "--init",
    "--read-only",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges:true",
    `--user=${nonRootUser}`,
    `--cpus=${job.ceilings.cpus}`,
    `--memory=${job.ceilings.memoryMb}m`,
    `--memory-swap=${job.ceilings.memoryMb}m`,
    `--pids-limit=${job.ceilings.pidsLimit}`,
    `--network=${requestedNetwork}`,
    `--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=${job.ceilings.scratchLimitMb}m`,
    `--mount=type=bind,src=${path.resolve(options.scratchHostDir)},dst=/scratch`,
    "-e",
    "NODE_ENV=production",
    "-e",
    `OWERA_JOB_ID=${job.jobId}`,
    "-e",
    `OWERA_RUN_ID=${job.runId}`,
    "-e",
    `OWERA_WORKER_TYPE=${job.workerType}`,
    "-e",
    `OWERA_DEEPER_SCANNING_ENABLED=${job.deeperScanningEnabled ? "1" : "0"}`,
  ];

  if (options.egressBrokerUrl && requestedNetwork !== "none") {
    args.push("-e", `OWERA_EGRESS_BROKER=${options.egressBrokerUrl}`);
  }

  if (job.workerType === "source" && job.sourceTarget) {
    assertSafeMountPath(job.sourceTarget.snapshotPath, "sourceTarget");
    args.push(
      `--mount=type=bind,src=${path.resolve(job.sourceTarget.snapshotPath)},dst=/workspace,readonly`,
    );
  }

  args.push(image);

  assertNoSecretCliArgs(args);

  return {
    runtime,
    image,
    args,
    networkMode: requestedNetwork,
    nonRootUser,
  };
}

export interface WorkerExecutionContext {
  readonly job: WorkerJobPayload;
  readonly policy: ScopePolicy;
  readonly budget: BudgetTracker;
  readonly scratchDir: string;
  readonly evidenceStore: EvidenceStore;
  readonly signal: AbortSignal;
  readonly secretInjector?: WorkerSecretInjector;
  registerCleanup(fn: () => Promise<void> | void): void;
}

export interface WorkerHandler {
  readonly workerType: WorkerType;
  readonly version: string;
  execute(context: WorkerExecutionContext): Promise<AuditResult>;
}

export interface RunWorkerProcessOptions {
  readonly jobInput: unknown;
  readonly scratchRoot?: string;
  readonly artifactsRoot?: string;
  readonly signal?: AbortSignal;
  readonly heartbeatIntervalMs?: number;
  readonly scopePolicyOptions?: ScopePolicyOptions;
  readonly lookupLiveApproval?: (
    approvalId: string,
  ) => ApprovalRecord | undefined;
  readonly secretProvider?: SecretProvider;
  readonly onHeartbeat?: (heartbeat: WorkerHeartbeat) => void;
  readonly onSecretLeak?: (
    incident: SecretLeakIncident,
  ) => Promise<void> | void;
}

function sanitizeReason(reason: unknown): string {
  const raw = reason instanceof Error ? reason.message : String(reason);
  try {
    const redacted = redactSensitiveEvidence(raw, "text/plain");
    return redacted.buffer.toString("utf8").trim() || "Worker execution failed";
  } catch {
    return "Worker execution failed (sensitive details redacted)";
  }
}

/**
 * Validates that a host source snapshot path exists, is not a symlink,
 * and contains no path traversal before passing to the source worker.
 */
export async function validateSourceSnapshotPath(
  snapshotPath: string,
  allowedRoot?: string,
): Promise<string> {
  assertSafeMountPath(snapshotPath, "sourceSnapshot");
  const resolved = path.resolve(snapshotPath);
  const stat = await lstat(resolved);
  if (stat.isSymbolicLink()) {
    throw new Error(`Rejected symlink source snapshot '${snapshotPath}'`);
  }
  const real = await realpath(resolved);
  if (allowedRoot) {
    const realAllowed = await realpath(path.resolve(allowedRoot));
    const withSep = realAllowed.endsWith(path.sep)
      ? realAllowed
      : `${realAllowed}${path.sep}`;
    if (real !== realAllowed && !real.startsWith(withSep)) {
      throw new Error(
        `Source snapshot '${snapshotPath}' escapes allowed root '${allowedRoot}'`,
      );
    }
  }
  return real;
}

/**
 * Standard worker process harness implementing:
 * validated job in -> heartbeat/cancel/timeout -> sanitized AuditResult out -> scratch cleanup.
 */
export async function runWorkerProcess(
  handler: WorkerHandler,
  options: RunWorkerProcessOptions,
): Promise<WorkerResultEnvelope> {
  let job: WorkerJobPayload;
  try {
    assertNoPayloadSecrets(options.jobInput, "jobInput");
    job = WorkerJobPayload.parse(options.jobInput);
  } catch (err) {
    return WorkerResultEnvelope.parse({
      jobId:
        typeof options.jobInput === "object" &&
        options.jobInput !== null &&
        "jobId" in options.jobInput &&
        typeof options.jobInput.jobId === "string"
          ? options.jobInput.jobId
          : "unknown-job",
      runId:
        typeof options.jobInput === "object" &&
        options.jobInput !== null &&
        "runId" in options.jobInput &&
        typeof options.jobInput.runId === "string"
          ? options.jobInput.runId
          : "unknown-run",
      workerType: handler.workerType,
      status: "denied",
      errorReason: sanitizeReason(err),
      cleanupCompleted: true,
      finishedAt: new Date().toISOString(),
    });
  }

  if (job.workerType !== handler.workerType) {
    return WorkerResultEnvelope.parse({
      jobId: job.jobId,
      runId: job.runId,
      workerType: handler.workerType,
      status: "denied",
      errorReason: `Worker type mismatch: expected '${handler.workerType}', got '${job.workerType}'`,
      cleanupCompleted: true,
      finishedAt: new Date().toISOString(),
    });
  }

  const approvalCheck = evaluateApproval({
    approval: job.approvalSnapshot,
    targetUrl: job.config.target.baseUrl,
    environment: job.config.scope.mode,
    requestedMode: job.requestedMode,
    authenticated: job.requestedTestAccountRef !== undefined,
    ...(job.requestedTestAccountRef !== undefined
      ? { requestedTestAccountRef: job.requestedTestAccountRef }
      : {}),
    deeperScanningEnabled: job.deeperScanningEnabled ?? false,
    requiresExternalEgress: job.requiresExternalEgress,
    ...(options.lookupLiveApproval
      ? { lookupLiveApproval: options.lookupLiveApproval }
      : {}),
  });

  if (!approvalCheck.allowed) {
    return WorkerResultEnvelope.parse({
      jobId: job.jobId,
      runId: job.runId,
      workerType: handler.workerType,
      status: "denied",
      errorReason: `${approvalCheck.code}: ${approvalCheck.reason}`,
      cleanupCompleted: true,
      finishedAt: new Date().toISOString(),
    });
  }

  const policy = createScopePolicy(job.config, options.scopePolicyOptions);
  const urlDecision = evaluateScopePolicy(policy, job.config.target.baseUrl);
  if (!policy || !urlDecision.allowed) {
    return WorkerResultEnvelope.parse({
      jobId: job.jobId,
      runId: job.runId,
      workerType: handler.workerType,
      status: "denied",
      errorReason: urlDecision.allowed
        ? "Scope policy unavailable"
        : urlDecision.reason,
      cleanupCompleted: true,
      finishedAt: new Date().toISOString(),
    });
  }

  const effectiveDurationMs = Math.min(
    job.config.scope.maxDurationMs,
    job.ceilings.timeoutMs,
    approvalCheck.enforcedLimits.maxDurationMs,
  );
  const effectiveRequests = Math.min(
    job.config.scope.maxRequests,
    approvalCheck.enforcedLimits.maxRequests,
  );

  const budget = new BudgetTracker({
    ...job.config.scope,
    maxRequests: effectiveRequests,
    maxDurationMs: effectiveDurationMs,
  });

  const controller = new AbortController();
  const cleanups: Array<() => Promise<void> | void> = [];
  let heartbeatSeq = 0;

  const emitHeartbeat = (state: WorkerHeartbeatState): void => {
    if (!options.onHeartbeat) return;
    const hb = WorkerHeartbeat.parse({
      jobId: job.jobId,
      runId: job.runId,
      workerType: handler.workerType,
      seq: heartbeatSeq,
      timestamp: new Date().toISOString(),
      state,
      memoryRssBytes: process.memoryUsage().rss,
    });
    heartbeatSeq += 1;
    options.onHeartbeat(hb);
  };

  const baseScratch = path.resolve(
    options.scratchRoot ?? path.join(os.tmpdir(), "owerva-worker-scratch"),
  );
  await mkdir(baseScratch, { recursive: true, mode: 0o700 });
  const scratchDir = await mkdtemp(path.join(baseScratch, `${job.jobId}-`));
  const runRoot = path.resolve(
    options.artifactsRoot ?? path.join(scratchDir, "artifacts"),
  );

  let secretBroker: WorkerSecretBroker | undefined;
  let secretInjector: WorkerSecretInjector | undefined;
  let activeLeases: readonly ActiveSecretLease[] = [];

  if (options.secretProvider && job.requestedTestAccountRef) {
    secretBroker = new WorkerSecretBroker(options.secretProvider);
    const acquired = await secretBroker.acquireWorkerInjector({
      snapshot: job.approvalSnapshot,
      workerKind: handler.workerType,
      targetUrl: urlDecision.normalized,
      requestedMode: job.requestedMode,
      accountRef: job.requestedTestAccountRef,
      deeperScanningEnabled: job.deeperScanningEnabled ?? false,
      ...(options.lookupLiveApproval
        ? { lookupLiveApproval: options.lookupLiveApproval }
        : {}),
    });
    secretInjector = acquired.injector;
    activeLeases = secretBroker.getActiveLeasesForRedaction();
  }

  const evidenceStore = new EvidenceStore({
    runId: job.runId,
    runRoot,
    authenticated: job.requestedTestAccountRef !== undefined,
    allowAuthenticatedCapture: job.allowAuthenticatedCapture ?? false,
    activeSecretLeases: activeLeases,
    onSecretLeak: async (incident) => {
      if (secretBroker) {
        await secretBroker.revokeForIncident({
          ...(incident.credentialRef
            ? { credentialRef: incident.credentialRef }
            : {}),
          ...(incident.leaseId ? { leaseId: incident.leaseId } : {}),
          reason: `Accidental secret leak in worker '${handler.workerType}'`,
        });
      }
      await options.onSecretLeak?.(incident);
    },
  });

  const onAbort = () => {
    if (!controller.signal.aborted) {
      controller.abort(options.signal?.reason ?? new Error("Worker cancelled"));
      budget.cancel("Worker cancelled");
      emitHeartbeat("cancelling");
    }
  };
  if (options.signal) {
    if (options.signal.aborted) {
      onAbort();
    } else {
      options.signal.addEventListener("abort", onAbort, { once: true });
    }
  }

  const timeoutTimer = setTimeout(() => {
    if (!controller.signal.aborted) {
      controller.abort(
        new Error(`Worker timed out after ${effectiveDurationMs}ms`),
      );
      budget.cancel("Worker timeout exceeded");
      emitHeartbeat("cancelling");
    }
  }, effectiveDurationMs);

  const heartbeatIntervalMs = options.heartbeatIntervalMs ?? 500;
  const heartbeatTimer = options.onHeartbeat
    ? setInterval(() => emitHeartbeat("running"), heartbeatIntervalMs)
    : undefined;

  let status: WorkerResultEnvelope["status"];
  let result: AuditResult | undefined;
  let errorReason: string | undefined;
  let cleanupCompleted: boolean;

  try {
    emitHeartbeat("starting");
    if (controller.signal.aborted) {
      status = "cancelled";
      errorReason = sanitizeReason(controller.signal.reason ?? "Cancelled");
    } else {
      const rawResult = await handler.execute({
        job,
        policy,
        budget,
        scratchDir,
        evidenceStore,
        signal: controller.signal,
        ...(secretInjector ? { secretInjector } : {}),
        registerCleanup: (fn) => cleanups.push(fn),
      });
      result = AuditResult.parse(rawResult);
      if (result.runId !== job.runId) {
        throw new Error(
          `Worker emitted mismatched runId '${result.runId}' (expected '${job.runId}')`,
        );
      }
      status = "completed";
    }
  } catch (err) {
    if (controller.signal.aborted) {
      status = "cancelled";
      errorReason = sanitizeReason(controller.signal.reason ?? err);
    } else {
      status = "failed";
      errorReason = sanitizeReason(err);
    }
  } finally {
    clearTimeout(timeoutTimer);
    if (heartbeatTimer) {
      clearInterval(heartbeatTimer);
    }
    if (options.signal) {
      options.signal.removeEventListener("abort", onAbort);
    }
    emitHeartbeat("cleaning-up");

    for (const cleanup of cleanups.splice(0).reverse()) {
      try {
        await cleanup();
      } catch {
        // Keep tearing down remaining worker resources
      }
    }

    try {
      await rm(scratchDir, { recursive: true, force: true });
      cleanupCompleted = true;
    } catch {
      cleanupCompleted = false;
    }
  }

  return WorkerResultEnvelope.parse({
    jobId: job.jobId,
    runId: job.runId,
    workerType: handler.workerType,
    status,
    ...(result !== undefined ? { result } : {}),
    ...(errorReason !== undefined ? { errorReason } : {}),
    cleanupCompleted,
    finishedAt: new Date().toISOString(),
  });
}

/**
 * Narrow reviewed broker mediating job dispatch and sanitized evidence/result acceptance
 * between management plane and untrusted workers.
 */
export class WorkerBroker {
  prepareJob(input: {
    readonly jobId: string;
    readonly runId: string;
    readonly workerType: WorkerType;
    readonly config: AuditConfig;
    readonly approval: ApprovalRecord;
    readonly requestedMode: WorkerJobPayload["requestedMode"];
    readonly ceilings: WorkerJobPayload["ceilings"];
    readonly requestedTestAccountRef?: string;
    readonly sourceTarget?: WorkerJobPayload["sourceTarget"];
    readonly deeperScanningEnabled?: boolean;
    readonly allowAuthenticatedCapture?: boolean;
    readonly requiresExternalEgress?: boolean;
  }): WorkerJobPayload {
    assertNoPayloadSecrets(input.config, "config");
    const snapshot: ApprovalSnapshot = createApprovalSnapshot(input.approval, {
      snapshotId: `snap-${input.jobId}`,
      jobId: input.jobId,
      runId: input.runId,
    });

    const job = WorkerJobPayload.parse({
      jobId: input.jobId,
      runId: input.runId,
      workerType: input.workerType,
      config: input.config,
      approvalSnapshot: snapshot,
      requestedMode: input.requestedMode,
      ...(input.requestedTestAccountRef
        ? { requestedTestAccountRef: input.requestedTestAccountRef }
        : {}),
      ...(input.sourceTarget ? { sourceTarget: input.sourceTarget } : {}),
      ceilings: input.ceilings,
      ...(input.deeperScanningEnabled !== undefined
        ? { deeperScanningEnabled: input.deeperScanningEnabled }
        : {}),
      ...(input.allowAuthenticatedCapture !== undefined
        ? { allowAuthenticatedCapture: input.allowAuthenticatedCapture }
        : {}),
      ...(input.requiresExternalEgress !== undefined
        ? { requiresExternalEgress: input.requiresExternalEgress }
        : {}),
    });

    assertNoPayloadSecrets(job, "preparedJob");
    return job;
  }

  acceptResult(
    job: WorkerJobPayload,
    rawEnvelope: unknown,
  ): WorkerResultEnvelope {
    assertNoPayloadSecrets(rawEnvelope, "workerEnvelope");
    const envelope = WorkerResultEnvelope.parse(rawEnvelope);
    if (envelope.jobId !== job.jobId || envelope.runId !== job.runId) {
      throw new Error(
        "Broker rejected worker result with mismatched jobId/runId",
      );
    }
    if (envelope.workerType !== job.workerType) {
      throw new Error(
        "Broker rejected worker result with mismatched workerType",
      );
    }
    return envelope;
  }
}
