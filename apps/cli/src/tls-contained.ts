import { createHash, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { PINNED_TESTSSL_TOOL, runTestsslAudit } from "@owerva/adapter-zap";
import { loadConfigFile } from "@owerva/config";
import { ConfigValidationError, WorkerBroker } from "@owerva/core";
import { ApprovalRecord } from "@owerva/schema";
import { BudgetTracker, createScopePolicy, evaluateApproval } from "@owerva/scope";
import { brokerDnsArgs, podman } from "./live.js";

const BROKER_IMAGE = "localhost/owerva-egress-broker:local";

/** Run a TLS diagnostic in an internal network whose only egress is a scoped CONNECT broker. */
export async function runContainedTlsScan(configFile: string, approvalFile: string) {
  const config = (await loadConfigFile(configFile)).config;
  const approval = ApprovalRecord.parse(JSON.parse(await readFile(approvalFile, "utf8")));
  const target = new URL(config.target.baseUrl);
  if (config.scope.mode !== "staging" || target.protocol !== "https:" ||
      (target.port && target.port !== "443") || target.username || target.password ||
      target.search || target.hash || config.scope.allowedOrigins.length !== 1 ||
      config.scope.allowedOrigins[0] !== target.origin ||
      config.scope.maxPages > 1 || config.scope.maxDepth > 0 ||
      config.scope.maxRequests > 100 || config.scope.maxBytes > 20_000_000 ||
      config.scope.maxDurationMs > 180_000 ||
      (config.target.routes?.length ?? 0) > 0 || config.target.includeSitemap ||
      (config.journeys?.length ?? 0) > 0 || !approval.allowedMethods.includes("GET"))
    throw new ConfigValidationError("Contained TLS diagnostics require one approved HTTPS staging origin, <=100 connections, <=20 MB, <=180 seconds, and no journeys");
  const decision = evaluateApproval({ approval, targetUrl: target.toString(),
    environment: "staging", requestedMode: "passive", requestedMethod: "GET",
    requiresExternalEgress: true,
    requestedLimits: { maxRequests: config.scope.maxRequests,
      maxDurationMs: config.scope.maxDurationMs } });
  if (!decision.allowed) throw new ConfigValidationError(`${decision.code}: ${decision.reason}`);
  const policy = createScopePolicy(config, { allowNonFixtureModes: true });
  if (!policy) throw new ConfigValidationError("TLS scope policy unavailable");
  for (const image of [BROKER_IMAGE, PINNED_TESTSSL_TOOL.containerImage]) {
    const exists = await podman(["image", "exists", image], true);
    if (exists.code !== 0) throw new ConfigValidationError(`Contained TLS image is not cached: ${image}`);
  }

  const artifactRoot = path.resolve("artifacts");
  await mkdir(artifactRoot, { recursive: true });
  const scratch = await mkdtemp(path.join(artifactRoot, ".tls-contained-"));
  const suffix = randomBytes(5).toString("hex");
  const internalNet = `ow_tls_internal_${suffix}`;
  const externalNet = `ow_tls_external_${suffix}`;
  const brokerName = `owerva-tls-broker-${suffix}`;
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(new Error("TLS diagnostic timed out")), config.scope.maxDurationMs);
  const onSignal = () => abort.abort(new Error("TLS diagnostic cancelled"));
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);
  let internalCreated = false;
  let externalCreated = false;
  let brokerCreated = false;
  try {
    const job = new WorkerBroker().prepareJob({
      jobId: `job-tls-${suffix}`, runId: `run-tls-${suffix}`,
      workerType: "security", config, approval, requestedMode: "passive",
      requiresExternalEgress: true,
      ceilings: { cpus: 1, memoryMb: 512, pidsLimit: 128,
        timeoutMs: config.scope.maxDurationMs, scratchLimitMb: 128 },
    });
    await writeFile(path.join(scratch, "registration.json"), JSON.stringify({
      job, liveApproval: approval,
    }), { mode: 0o600 });
    await podman(["network", "create", "--internal", internalNet]); internalCreated = true;
    await podman(["network", "create", externalNet]); externalCreated = true;
    await podman(["run", "-d", "--name", brokerName, "--network", internalNet,
      ...brokerDnsArgs(),
      "--read-only", "--user", "65532:65532", "--cap-drop", "ALL",
      "--security-opt", "no-new-privileges:true", "--cpus", "1",
      "--memory", "256m", "--pids-limit", "64",
      "--mount", `type=bind,source=${scratch},target=/run/owerva,readonly`,
      "-e", "OWERA_TLS_BROKER_REGISTRATION_FILE=/run/owerva/registration.json",
      "--entrypoint", "node", BROKER_IMAGE, "/app/dist/tls-main.js"]);
    brokerCreated = true;
    await podman(["network", "connect", externalNet, brokerName]);

    const evidence: { id: string; kind: string; sha256: string; content: string }[] = [];
    const result = await runTestsslAudit({
      runId: job.runId, jobId: job.jobId, config, approval,
      policy, budget: new BudgetTracker(config.scope),
      requiresExternalEgress: true,
      environment: { browser: config.browsers[0] ?? "chromium", viewport: config.viewports[0]! },
      runtime: "podman", networkName: internalNet,
      proxyHostPort: `${brokerName}:8444`, scratchRoot: scratch,
      ceilings: job.ceilings, signal: abort.signal,
      recordEvidence: async item => {
        const sha256 = createHash("sha256").update(item.content).digest("hex");
        const id = `tls-${sha256.slice(0, 16)}`;
        evidence.push({ id, kind: item.kind, sha256, content: item.content });
        return { id };
      },
    });
    const brokerLog = await podman(["logs", brokerName], true);
    const brokerEvents = [...new Set((brokerLog.stdout + brokerLog.stderr)
      .match(/TLS_EVENT:(tcp-accepted|raw-tls-received|lf-connect-received|sslv2-record|tls-record-rejected|other-record|connect-received|upstream-connected|upstream-error|method-denied|denied-registration|denied-authority-or-budget|denied-dns|denied-dial)/g) ?? [])]
      .map(line => line.split(":")[1]);
    const outputPath = path.join(artifactRoot, `tls-contained-${suffix}.json`);
    await writeFile(outputPath, JSON.stringify({
      target: target.origin, runId: job.runId, approvalId: approval.approvalId,
      scannerNetwork: internalNet, broker: "scoped-CONNECT", brokerEvents, result, evidence,
    }, null, 2), { flag: "wx", mode: 0o600 });
    return { outputPath, brokerEvents, result };
  } finally {
    clearTimeout(timer);
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    // The adapter's scanner uses --rm; the fixed name is also removed on failures.
    await podman(["rm", "-f", `owerva-tls-job-tls-${suffix}`], true).catch(() => {});
    if (brokerCreated) await podman(["rm", "-f", brokerName], true).catch(() => {});
    if (externalCreated) await podman(["network", "rm", externalNet], true).catch(() => {});
    if (internalCreated) await podman(["network", "rm", internalNet], true).catch(() => {});
    if (path.dirname(scratch) === artifactRoot)
      await rm(scratch, { recursive: true, force: true });
  }
}
