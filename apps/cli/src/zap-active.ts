import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { PINNED_ZAP_TOOL, runZapAudit } from "@owerva/adapter-zap";
import { loadConfigFile } from "@owerva/config";
import { ConfigValidationError, WorkerBroker } from "@owerva/core";
import { ApprovalRecord, CoverageEntry, TestResult } from "@owerva/schema";
import { BudgetTracker, createScopePolicy, evaluateApproval } from "@owerva/scope";
import { brokerDnsArgs, podman } from "./live.js";

const BROKER_IMAGE = "localhost/owerva-egress-broker:local";
const PROXY_IMAGE = "localhost/owerva-zap-active-proxy:local";

async function makeCertificate(dir: string, host: string): Promise<void> {
  const openssl = process.platform === "win32" &&
    existsSync("C:/Program Files/Git/usr/bin/openssl.exe")
    ? "C:/Program Files/Git/usr/bin/openssl.exe" : "openssl";
  const args = ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
    "-subj", `/CN=${host}`, "-addext", `subjectAltName=DNS:${host}`,
    "-keyout", path.join(dir, "active-proxy.key"),
    "-out", path.join(dir, "active-proxy.crt")];
  await new Promise<void>((resolve, reject) => {
    const child = spawn(openssl, args, { shell: false, windowsHide: true,
      stdio: ["ignore", "ignore", "ignore"] });
    child.once("error", () => reject(new ConfigValidationError("OpenSSL is required for the active proxy certificate")));
    child.once("close", code => code === 0 ? resolve() :
      reject(new ConfigValidationError("Active proxy certificate generation failed")));
  });
}

async function inspectNetworks(containerName: string): Promise<string[]> {
  const inspected = await podman(["inspect", "--format", "{{json .NetworkSettings.Networks}}", containerName]);
  const parsed = JSON.parse(inspected.stdout) as Record<string, unknown>;
  return Object.keys(parsed).sort();
}

async function isInternal(networkName: string): Promise<boolean> {
  const inspected = await podman(["network", "inspect", "--format", "{{.Internal}}", networkName]);
  return inspected.stdout.trim() === "true";
}

async function isRunning(containerName: string): Promise<boolean> {
  const inspected = await podman(["inspect", "--format", "{{.State.Running}}", containerName], true);
  return inspected.code === 0 && inspected.stdout.trim() === "true";
}

export function summarizeActiveProxyState(
  proxyLog: { code: number; stdout: string; stderr: string },
  topologyVerifiedAfterScan: boolean,
): { proxyDenials: number | null; proxyDenialReasons: Record<string, number> | null;
  incompleteReason: string | null } {
  if (proxyLog.code !== 0)
    return { proxyDenials: null, proxyDenialReasons: null,
      incompleteReason: "The contained proxy log was unavailable; denied scanner requests cannot be ruled out." };
  const proxyDenialReasons: Record<string, number> = {};
  let proxyDenials = 0;
  for (const line of (proxyLog.stdout + proxyLog.stderr).split(/\r?\n/)) {
    if (!line.startsWith("owerva-active-proxy-denied:")) continue;
    proxyDenials += 1;
    const reason = line.slice("owerva-active-proxy-denied:".length);
    const key = /^[a-z0-9-]{1,60}$/.test(reason) ? reason : "other";
    proxyDenialReasons[key] = (proxyDenialReasons[key] ?? 0) + 1;
  }
  if (!topologyVerifiedAfterScan)
    return { proxyDenials, proxyDenialReasons,
      incompleteReason: "The contained broker/proxy topology was not healthy after the scan." };
  return { proxyDenials, proxyDenialReasons,
    incompleteReason: proxyDenials > 0
      ? "The contained proxy denied one or more scanner requests; active coverage is incomplete."
      : null };
}

async function waitForListener(containerName: string, port: number): Promise<void> {
  const probe = `const s=require('node:net').connect(${port},'127.0.0.1');` +
    `s.setTimeout(1000);s.on('connect',()=>process.exit(0));` +
    `s.on('error',()=>process.exit(1));s.on('timeout',()=>process.exit(1))`;
  for (let attempt = 0; attempt < 10; attempt += 1) {
    const result = await podman(["exec", containerName, "node", "-e", probe], true);
    if (result.code === 0) return;
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  throw new ConfigValidationError("Contained active service did not become ready");
}

/** A separately approved active run with ZAP isolated behind a request-inspecting proxy. */
export async function runContainedActiveZapScan(configFile: string, approvalFile: string) {
  const config = (await loadConfigFile(configFile)).config;
  const approval = ApprovalRecord.parse(JSON.parse(await readFile(approvalFile, "utf8")));
  const target = new URL(config.target.baseUrl);
  const routes = config.target.routes ?? [];
  const allowedPathnames = [target.pathname, ...routes];
  const multiPath = routes.length > 0;
  const samePaths = (paths: readonly string[] | undefined) =>
    Boolean(paths && paths.length === allowedPathnames.length &&
      JSON.stringify([...paths].sort()) === JSON.stringify([...allowedPathnames].sort()));
  const routeSelectionValid = routes.length <= 2 &&
    allowedPathnames.every(p => /^\/[a-zA-Z0-9/_-]*$/.test(p) && !p.includes("//")) &&
    new Set(allowedPathnames).size === allowedPathnames.length &&
    (!multiPath || (config.scope.maxPages === allowedPathnames.length &&
      samePaths(config.scope.allowedPaths) && samePaths(approval.allowedPaths)));
  const maxRequests = multiPath ? 300 : 100;
  const maxBytes = multiPath ? 20_000_000 : 10_000_000;
  const maxDurationMs = multiPath ? 300_000 : 180_000;
  if (config.scope.mode !== "staging" || config.profile !== "standard" ||
      target.protocol !== "https:" || target.port || target.username || target.password ||
      target.search || target.hash || !/^[a-z0-9.-]+$/i.test(target.hostname) ||
      config.scope.allowedOrigins.length !== 1 || config.scope.allowedOrigins[0] !== target.origin ||
      !routeSelectionValid || config.scope.maxPages > (multiPath ? 3 : 1) ||
      config.scope.maxDepth > 0 ||
      config.scope.maxRequests > maxRequests || config.scope.maxBytes > maxBytes ||
      config.scope.maxDurationMs > maxDurationMs ||
      config.target.includeSitemap ||
      (config.journeys?.length ?? 0) > 0 ||
      !approval.allowedModes.includes("active-scan") ||
      !approval.allowedMethods.includes("GET") || !approval.allowedMethods.includes("POST"))
    throw new ConfigValidationError("Active ZAP requires separately approved exact HTTPS staging paths, depth 0, bounded pages/requests/bytes/time, and GET/POST authorization");
  for (const pathname of allowedPathnames) {
    const decision = evaluateApproval({ approval,
      targetUrl: new URL(pathname, target.origin).toString(),
      environment: "staging", requestedMode: "active-scan", requestedMethod: "POST",
      deeperScanningEnabled: true, requiresExternalEgress: true,
      requestedLimits: { maxRequests: config.scope.maxRequests,
        maxDurationMs: config.scope.maxDurationMs,
        maxPages: config.scope.maxPages, maxBytes: config.scope.maxBytes } });
    if (!decision.allowed) throw new ConfigValidationError(`${decision.code}: ${decision.reason}`);
  }
  const policy = createScopePolicy(config, { allowNonFixtureModes: true });
  if (!policy) throw new ConfigValidationError("Active ZAP scope policy unavailable");
  for (const image of [BROKER_IMAGE, PROXY_IMAGE, PINNED_ZAP_TOOL.containerImage]) {
    const exists = await podman(["image", "exists", image], true);
    if (exists.code !== 0)
      throw new ConfigValidationError(`Required contained active image is not cached: ${image}`);
  }

  const artifactRoot = path.resolve("artifacts");
  await mkdir(artifactRoot, { recursive: true });
  const scratch = await mkdtemp(path.join(artifactRoot, ".zap-active-"));
  const brokerDir = path.join(scratch, "broker");
  const proxyDir = path.join(scratch, "proxy");
  await Promise.all([mkdir(brokerDir), mkdir(proxyDir)]);
  const suffix = randomBytes(5).toString("hex");
  const scannerNet = `ow_zap_active_scanner_${suffix}`;
  const brokerNet = `ow_zap_active_brokernet_${suffix}`;
  const externalNet = `ow_zap_active_external_${suffix}`;
  const brokerName = `ow_zap_active_broker_${suffix}`;
  const proxyName = `ow_zap_active_proxy_${suffix}`;
  const jobId = `job-zap-active-${suffix}`;
  const token = randomBytes(32).toString("base64url");
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(new Error("Active ZAP timed out")),
    config.scope.maxDurationMs);
  const onSignal = () => abort.abort(new Error("Active ZAP cancelled"));
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);
  let scannerCreated = false;
  let brokerNetCreated = false;
  let externalCreated = false;
  let brokerCreated = false;
  let proxyCreated = false;
  try {
    const job = new WorkerBroker().prepareJob({
      jobId, runId: `run-zap-active-${suffix}`, workerType: "browser",
      config, approval, requestedMode: "active-scan",
      deeperScanningEnabled: true, requiresExternalEgress: true,
      ceilings: { cpus: 1, memoryMb: 1024, pidsLimit: 256,
        timeoutMs: config.scope.maxDurationMs, scratchLimitMb: 128 },
    });
    await writeFile(path.join(brokerDir, "registration.json"), JSON.stringify({
      job, liveApproval: approval,
      tokenSha256: createHash("sha256").update(token).digest("hex"),
    }), { mode: 0o600 });
    await writeFile(path.join(proxyDir, "active-proxy-registration.json"), JSON.stringify({
      targetOrigin: target.origin, allowedPathnames,
      brokerUrl: `http://${brokerName}:8443`, jobId,
    }), { mode: 0o600 });
    await writeFile(path.join(proxyDir, "token"), token, { mode: 0o600 });
    await makeCertificate(proxyDir, target.hostname);
    await podman(["network", "create", "--internal", scannerNet]); scannerCreated = true;
    await podman(["network", "create", "--internal", brokerNet]); brokerNetCreated = true;
    await podman(["network", "create", externalNet]); externalCreated = true;
    await podman(["run", "-d", "--name", brokerName, "--network", brokerNet,
      ...brokerDnsArgs(),
      "--read-only", "--user", "65532:65532", "--cap-drop", "ALL",
      "--security-opt", "no-new-privileges:true", "--cpus", "1",
      "--memory", "512m", "--pids-limit", "128",
      "--mount", `type=bind,source=${brokerDir},target=/run/owerva,readonly`, BROKER_IMAGE]);
    brokerCreated = true;
    await podman(["network", "connect", externalNet, brokerName]);
    await podman(["run", "-d", "--name", proxyName, "--network", scannerNet,
      `--network-alias=${target.hostname}`, "--read-only", "--user", "65532:65532",
      "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE",
      "--security-opt", "no-new-privileges:true", "--cpus", "1",
      "--memory", "256m", "--pids-limit", "64",
      "--mount", `type=bind,source=${proxyDir},target=/run/owerva,readonly`, PROXY_IMAGE]);
    proxyCreated = true;
    await podman(["network", "connect", brokerNet, proxyName]);
    await Promise.all([waitForListener(brokerName, 8443), waitForListener(proxyName, 443)]);
    const verify = async () => {
      if (!await isInternal(scannerNet) || !await isInternal(brokerNet) ||
          await isInternal(externalNet)) return false;
      const [scannerPeers, brokerPeers] = await Promise.all([
        inspectNetworks(proxyName), inspectNetworks(brokerName)]);
      return JSON.stringify(scannerPeers) === JSON.stringify([brokerNet, scannerNet].sort()) &&
        JSON.stringify(brokerPeers) === JSON.stringify([brokerNet, externalNet].sort()) &&
        await isRunning(proxyName) && await isRunning(brokerName);
    };
    if (!await verify()) throw new ConfigValidationError("Active ZAP network topology verification failed");

    const evidence: { id: string; kind: string; sha256: string; content: string }[] = [];
    const result = await runZapAudit({
      runId: job.runId, jobId, config, approval, requestedMode: "active-scan",
      deeperScanningEnabled: true, requiresExternalEgress: true,
      policy, budget: new BudgetTracker(config.scope),
      environment: { browser: "chromium", viewport: config.viewports[0]! },
      runtime: "podman", networkName: scannerNet,
      activeContainment: { scannerNetwork: scannerNet, verify },
      scratchRoot: scratch, ceilings: job.ceilings, signal: abort.signal,
      recordEvidence: async item => {
        const sha256 = createHash("sha256").update(item.content).digest("hex");
        const id = `zap-${sha256.slice(0, 16)}`;
        evidence.push({ id, kind: item.kind, sha256, content: item.content });
        return { id };
      },
    });
    const proxyLog = await podman(["logs", proxyName], true);
    const topologyVerifiedAfterScan = await verify().catch(() => false);
    const { proxyDenials, proxyDenialReasons, incompleteReason } =
      summarizeActiveProxyState(proxyLog, topologyVerifiedAfterScan);
    const exportedResult = result.outcome === "completed" && incompleteReason
      ? { ...result, normalized: { ...result.normalized,
          results: [...result.normalized.results, TestResult.parse({
            ruleId: "OWERVA-ZAP-ACTIVE-EGRESS", ruleVersion: "1.0.0",
            targetId: target.toString(), outcome: "not-tested",
            evidenceIds: [], reason: incompleteReason,
          })],
          coverage: [...result.normalized.coverage, CoverageEntry.parse({
            ruleId: "OWERVA-ZAP-ACTIVE-EGRESS", targetId: target.toString(),
            environment: { browser: "chromium", viewport: config.viewports[0]! },
            planned: true, outcome: "not-tested", reason: incompleteReason,
          })] } }
      : result;
    const outputPath = path.join(artifactRoot, `zap-active-${suffix}.json`);
    await writeFile(outputPath, JSON.stringify({
      target: target.toString(), runId: job.runId, approvalId: approval.approvalId,
      scannerNetworkInternal: true, brokerNetworkInternal: true,
      topologyVerifiedAfterScan, proxyDenials, proxyDenialReasons,
      coverageIncomplete: result.outcome !== "completed" || !!incompleteReason,
      result: exportedResult, evidence,
    }, null, 2), { flag: "wx", mode: 0o600 });
    return { outputPath, proxyDenials, proxyDenialReasons,
      coverageIncomplete: result.outcome !== "completed" || !!incompleteReason,
      result: exportedResult };
  } finally {
    clearTimeout(timer);
    process.removeListener("SIGINT", onSignal);
    process.removeListener("SIGTERM", onSignal);
    await podman(["rm", "-f", `owerva-zap-${jobId}`], true).catch(() => {});
    if (proxyCreated) await podman(["rm", "-f", proxyName], true).catch(() => {});
    if (brokerCreated) await podman(["rm", "-f", brokerName], true).catch(() => {});
    if (externalCreated) await podman(["network", "rm", externalNet], true).catch(() => {});
    if (brokerNetCreated) await podman(["network", "rm", brokerNet], true).catch(() => {});
    if (scannerCreated) await podman(["network", "rm", scannerNet], true).catch(() => {});
    if (path.resolve(path.dirname(scratch)) === artifactRoot &&
        path.resolve(scratch).startsWith(`${artifactRoot}${path.sep}`))
      await rm(scratch, { recursive: true, force: true });
    const [containers, networks] = await Promise.all([
      podman(["ps", "-a", "--format", "{{.Names}}"], true),
      podman(["network", "ls", "--format", "{{.Name}}"], true),
    ]);
    if (containers.code !== 0 || networks.code !== 0 ||
        containers.stdout.includes(suffix) || networks.stdout.includes(suffix))
      throw new Error("Active ZAP cleanup could not be verified; inspect Podman resources before retrying");
  }
}
