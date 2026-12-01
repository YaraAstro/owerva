import { createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { loadConfigFile } from "@owerva/config";
import { ConfigValidationError, WorkerBroker } from "@owerva/core";
import { ApprovalRecord, AuditResult, AuditRun } from "@owerva/schema";
import { evaluateApproval } from "@owerva/scope";

const BROKER_IMAGE = "localhost/owerva-egress-broker:local";
const BROWSER_IMAGE = "localhost/owerva-browser-worker:local";

async function podman(
  args: string[],
  allowNonzero = false,
  signal?: AbortSignal,
): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn("podman", args, {
      shell: false,
      windowsHide: true,
      signal,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (data: Buffer) => {
      stdout += data.toString();
    });
    child.stderr.on("data", (data: Buffer) => {
      stderr += data.toString();
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0 && !allowNonzero)
        reject(
          new Error(`podman ${args[0]} failed (${code}): ${stderr.trim()}`),
        );
      else resolve({ code: code ?? 1, stdout, stderr });
    });
  });
}

export async function runLiveScan(configFile: string, approvalFile: string) {
  const resolvedConfig = await loadConfigFile(configFile);
  const config = resolvedConfig.config;
  const approval = ApprovalRecord.parse(
    JSON.parse(await readFile(approvalFile, "utf8")),
  );
  const target = new URL(config.target.baseUrl);
  if (
    config.scope.mode !== "staging" ||
    target.protocol !== "https:" ||
    config.scope.maxPages > 3 ||
    config.scope.maxDepth > 2 ||
    config.scope.maxRequests > 100 ||
    config.scope.maxBytes > 10_000_000 ||
    config.scope.maxDurationMs > 90_000 ||
    config.browsers.some((browser) => browser !== "chromium") ||
    config.viewports.length > 2
  )
    throw new ConfigValidationError(
      "Live passive scan requires HTTPS staging, Chromium, <=3 pages, depth <=2, <=100 requests, <=10 MB, <=90 seconds, and <=2 viewports",
    );

  const check = evaluateApproval({
    approval,
    targetUrl: target.toString(),
    environment: "staging",
    requestedMode: "passive",
    requiresExternalEgress: true,
    requestedLimits: {
      maxRequests: config.scope.maxRequests,
      maxDurationMs: config.scope.maxDurationMs,
    },
  });
  if (!check.allowed)
    throw new ConfigValidationError(`${check.code}: ${check.reason}`);

  const artifactRoot = path.resolve("artifacts");
  await mkdir(artifactRoot, { recursive: true });
  const jobDir = await mkdtemp(path.join(artifactRoot, ".live-job-"));
  const suffix = randomBytes(5).toString("hex");
  const internalNet = `ow_live_internal_${suffix}`;
  const externalNet = `ow_live_external_${suffix}`;
  const brokerName = `ow_live_broker_${suffix}`;
  const browserName = `ow_live_browser_${suffix}`;
  const controller = new AbortController();
  const onSignal = () => controller.abort(new Error("Live scan cancelled"));
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);
  let internalCreated = false;
  let externalCreated = false;
  let brokerCreated = false;
  try {
    const job = new WorkerBroker().prepareJob({
      jobId: `job-${suffix}`,
      runId: `run-${suffix}`,
      workerType: "browser",
      config,
      approval,
      requestedMode: "passive",
      requiresExternalEgress: true,
      ceilings: {
        cpus: 1,
        memoryMb: 1024,
        pidsLimit: 256,
        timeoutMs: config.scope.maxDurationMs,
        scratchLimitMb: 256,
      },
    });
    const token = randomBytes(32).toString("base64url");
    await writeFile(
      path.join(jobDir, "registration.json"),
      JSON.stringify({
        job,
        liveApproval: approval,
        tokenSha256: createHash("sha256").update(token).digest("hex"),
      }),
      { mode: 0o600 },
    );
    await writeFile(path.join(jobDir, "token"), token, { mode: 0o600 });
    await podman(["network", "create", "--internal", internalNet]);
    internalCreated = true;
    await podman(["network", "create", externalNet]);
    externalCreated = true;
    await podman([
      "run",
      "-d",
      "--name",
      brokerName,
      "--network",
      internalNet,
      "--read-only",
      "--user",
      "65532:65532",
      "--cap-drop",
      "ALL",
      "--security-opt",
      "no-new-privileges:true",
      "--cpus",
      "1",
      "--memory",
      "512m",
      "--pids-limit",
      "128",
      "--mount",
      `type=bind,source=${jobDir},target=/run/owerva,readonly`,
      BROKER_IMAGE,
    ]);
    brokerCreated = true;
    await podman(["network", "connect", externalNet, brokerName]);
    const worker = await podman(
      [
        "run",
        "--rm",
        "--name",
        browserName,
        "--network",
        internalNet,
        "--read-only",
        "--user",
        "pwuser",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "SYS_CHROOT",
        "--security-opt",
        "no-new-privileges:true",
        "--cpus",
        "1",
        "--memory",
        "1024m",
        "--pids-limit",
        "256",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,size=256m",
        "--tmpfs",
        "/scratch:rw,noexec,nosuid,nodev,size=256m",
        "--mount",
        `type=bind,source=${jobDir},target=/run/owerva,readonly`,
        "--mount",
        `type=bind,source=${artifactRoot},target=/artifacts`,
        "-e",
        `OWERA_EGRESS_BROKER=http://${brokerName}:8443`,
        "-e",
        "OWERA_BROKER_TOKEN_FILE=/run/owerva/token",
        "-e",
        "OWERA_BROWSER_JOB_FILE=/run/owerva/registration.json",
        "-e",
        "OWERA_ARTIFACTS_ROOT=/artifacts",
        "-e",
        "OWERA_LIVE_AUDIT=1",
        BROWSER_IMAGE,
      ],
      true,
      controller.signal,
    );
    const line = worker.stdout.trim().split(/\r?\n/).at(-1);
    if (!line)
      throw new Error(
        `Browser worker produced no result: ${worker.stderr.trim()}`,
      );
    const output = JSON.parse(line) as Record<string, unknown>;
    const run = AuditRun.parse(output.run);
    const result = AuditResult.parse(output.result);
    if (typeof output.artifactDir !== "string")
      throw new Error("Worker omitted artifact directory");
    return {
      run,
      result,
      exitCode: worker.code,
      artifactDir: path.join(artifactRoot, path.basename(output.artifactDir)),
      isStubCoverageOnly: output.isStubCoverageOnly === true,
    };
  } finally {
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    await podman(["rm", "-f", browserName], true).catch(() => {});
    if (brokerCreated)
      await podman(["rm", "-f", brokerName], true).catch(() => {});
    if (externalCreated)
      await podman(["network", "rm", externalNet], true).catch(() => {});
    if (internalCreated)
      await podman(["network", "rm", internalNet], true).catch(() => {});
    if (path.dirname(jobDir) === artifactRoot)
      await rm(jobDir, { recursive: true, force: true });
  }
}
