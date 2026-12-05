import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { loadConfigFile } from "@owerva/config";
import { ConfigValidationError, WorkerBroker } from "@owerva/core";
import { ApprovalRecord } from "@owerva/schema";
import { evaluateApproval } from "@owerva/scope";
import { podman } from "./live.js";

export async function runAuthReadScan(
  configFile: string, approvalFile: string, credentialFile: string,
  accountRef: string, loginPath: string, protectedPaths: string[],
) {
  const config = (await loadConfigFile(configFile)).config;
  const approval = ApprovalRecord.parse(JSON.parse(await readFile(approvalFile, "utf8")));
  const credentialPath = path.resolve(credentialFile);
  if (!(await stat(credentialPath)).isFile()) throw new ConfigValidationError("Credential path must be a file");
  const target = new URL(config.target.baseUrl);
  const paths = [loginPath, ...protectedPaths];
  if (config.scope.mode !== "staging" || target.protocol !== "https:" ||
      config.browsers.length !== 1 || config.browsers[0] !== "chromium" ||
      config.scope.maxPages > 4 || config.scope.maxRequests > 100 ||
      config.scope.maxBytes > 10_000_000 || config.scope.maxDurationMs > 180_000 ||
      protectedPaths.length < 1 || protectedPaths.length > 3 ||
      !paths.every(p => /^\/[a-zA-Z0-9/_-]*$/.test(p) && !p.includes("//")) ||
      !/^[a-zA-Z0-9._-]{3,64}$/.test(accountRef))
    throw new ConfigValidationError("Authenticated read requires bounded HTTPS staging config and simple read-only paths");
  for (const checkPath of paths) {
    const check = evaluateApproval({ approval,
      targetUrl: new URL(checkPath, target.origin).toString(),
      environment: "staging", requestedMode: "authenticated-read",
      requestedMethod: "GET", authenticated: true,
      requestedTestAccountRef: accountRef,
      deeperScanningEnabled: true, requiresExternalEgress: true,
      requestedLimits: { maxRequests: config.scope.maxRequests, maxDurationMs: config.scope.maxDurationMs },
    });
    if (!check.allowed) throw new ConfigValidationError(`${check.code}: ${check.reason}`);
  }
  if (!approval.allowedMethods.includes("POST"))
    throw new ConfigValidationError("Auth approval must include the password-login POST");
  const artifactRoot = path.resolve("artifacts");
  await mkdir(artifactRoot, { recursive: true });
  const jobDir = await mkdtemp(path.join(artifactRoot, ".auth-job-"));
  const suffix = randomBytes(5).toString("hex");
  const internalNet = `ow_auth_internal_${suffix}`;
  const externalNet = `ow_auth_external_${suffix}`;
  const brokerName = `ow_auth_broker_${suffix}`;
  const browserName = `ow_auth_browser_${suffix}`;
  let internalCreated = false;
  let externalCreated = false;
  let brokerCreated = false;
  try {
    const job = new WorkerBroker().prepareJob({
      jobId: `job-${suffix}`, runId: `run-${suffix}`,
      workerType: "browser", config, approval,
      requestedMode: "authenticated-read", requestedTestAccountRef: accountRef,
      deeperScanningEnabled: true, requiresExternalEgress: true,
      ceilings: { cpus: 1, memoryMb: 1024, pidsLimit: 256,
        timeoutMs: config.scope.maxDurationMs, scratchLimitMb: 256 },
    });
    const token = randomBytes(32).toString("base64url");
    await writeFile(path.join(jobDir, "registration.json"), JSON.stringify({
      job, liveApproval: approval,
      authSpec: { loginPath, protectedPaths, accountRef },
      tokenSha256: createHash("sha256").update(token).digest("hex"),
    }), { mode: 0o600 });
    await writeFile(path.join(jobDir, "token"), token, { mode: 0o600 });
    await podman(["network", "create", "--internal", internalNet]); internalCreated = true;
    await podman(["network", "create", externalNet]); externalCreated = true;
    await podman(["run", "-d", "--name", brokerName, "--network", internalNet,
      "--read-only", "--user", "65532:65532", "--cap-drop", "ALL",
      "--security-opt", "no-new-privileges:true", "--cpus", "1", "--memory", "512m",
      "--pids-limit", "128", "--mount", `type=bind,source=${jobDir},target=/run/owerva,readonly`,
      "localhost/owerva-egress-broker:local"]); brokerCreated = true;
    await podman(["network", "connect", externalNet, brokerName]);
    const worker = await podman(["run", "--rm", "--name", browserName,
      "--network", internalNet, "--read-only", "--user", "pwuser",
      "--cap-drop", "ALL", "--cap-add", "SYS_CHROOT",
      "--security-opt", "no-new-privileges:true", "--cpus", "1",
      "--memory", "1024m", "--pids-limit", "256",
      "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m",
      "--tmpfs", "/scratch:rw,noexec,nosuid,nodev,size=256m",
      "--mount", `type=bind,source=${jobDir},target=/run/owerva,readonly`,
      "--mount", `type=bind,source=${credentialPath},target=/run/owerva-auth/credential.json,readonly`,
      "-e", `OWERA_EGRESS_BROKER=http://${brokerName}:8443`,
      "-e", "OWERA_BROKER_TOKEN_FILE=/run/owerva/token",
      "-e", "OWERA_BROWSER_JOB_FILE=/run/owerva/registration.json",
      "-e", "OWERA_AUTH_CREDENTIAL_FILE=/run/owerva-auth/credential.json",
      "-e", "OWERA_AUTH_READ=1", "localhost/owerva-browser-worker:local"], true);
    const line = worker.stdout.trim().split(/\r?\n/).at(-1);
    if (!line) throw new Error("Authenticated worker produced no result");
    const output = JSON.parse(line) as Record<string, unknown>;
    if (!["completed", "not-tested", "scanner-error"].includes(String(output.outcome)))
      throw new Error("Authenticated worker result malformed");
    if (worker.code !== 0) throw new Error("Authenticated worker failed");
    return output;
  } finally {
    await podman(["rm", "-f", browserName], true).catch(() => {});
    if (brokerCreated) await podman(["rm", "-f", brokerName], true).catch(() => {});
    if (externalCreated) await podman(["network", "rm", externalNet], true).catch(() => {});
    if (internalCreated) await podman(["network", "rm", internalNet], true).catch(() => {});
    if (path.dirname(jobDir) === artifactRoot) await rm(jobDir, { recursive: true, force: true });
  }
}
