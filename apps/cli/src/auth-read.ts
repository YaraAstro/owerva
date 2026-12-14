import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
import { loadConfigFile } from "@owerva/config";
import { ConfigValidationError, WorkerBroker } from "@owerva/core";
import { ApprovalRecord } from "@owerva/schema";
import { evaluateApproval } from "@owerva/scope";
import { brokerDnsArgs, podman } from "./live.js";

/** Only approved, nonsecret fields are allowed across the worker output boundary. */
export function projectAuthReadResult(output: Record<string, unknown>, accountRef: string, protectedPaths: string[]) {
  if (!["completed", "not-tested", "scanner-error"].includes(String(output.outcome)))
    throw new Error("Authenticated worker result malformed");
  if (output.outcome !== "completed") {
    const phases = ["anonymous", "authenticated"];
    const steps = ["open-login", "await-login-load", "fill-email", "fill-password", "submit-login", "await-post-login", "read-protected"];
    const categories = ["rate-limit", "transport", "duration-budget", "scope",
      "browser-dns", "browser-connection-reset", "browser-timeout", "form-invalid", "not-tested", "scanner-error"];
    const boundedCount = (raw: unknown, max = 1000) => Number.isSafeInteger(raw) &&
      Number(raw) >= 0 && Number(raw) <= max ? Number(raw) : undefined;
    return {
      outcome: output.outcome,
      phase: phases.includes(String(output.phase)) ? output.phase : "unknown",
      step: steps.includes(String(output.step)) ? output.step : undefined,
      failureCategory: categories.includes(String(output.failureCategory)) ? output.failureCategory : "unknown",
      interceptedRequests: boundedCount(output.interceptedRequests),
      authPostAttempts: boundedCount(output.authPostAttempts, 100),
      firstPartyScriptsRequested: boundedCount(output.firstPartyScriptsRequested),
      firstPartyScriptsLoaded: boundedCount(output.firstPartyScriptsLoaded),
      firstPartyScriptsHttpError: boundedCount(output.firstPartyScriptsHttpError),
      firstPartyScriptsFailed: boundedCount(output.firstPartyScriptsFailed),
      pageErrorCount: boundedCount(output.pageErrorCount),
      submitButtonVisible: typeof output.submitButtonVisible === "boolean"
        ? output.submitButtonVisible : null,
      submitButtonEnabled: typeof output.submitButtonEnabled === "boolean"
        ? output.submitButtonEnabled : null,
      submitClickCompleted: output.submitClickCompleted === true,
      submitEventObserved: typeof output.submitEventObserved === "boolean"
        ? output.submitEventObserved : null,
      loginFormBusyAfterClick: typeof output.loginFormBusyAfterClick === "boolean"
        ? output.loginFormBusyAfterClick : null,
      loginAlertVisible: typeof output.loginAlertVisible === "boolean"
        ? output.loginAlertVisible : null,
      loginLoadObserved: output.loginLoadObserved === true,
      formValidBeforeClick: typeof output.formValidBeforeClick === "boolean"
        ? output.formValidBeforeClick : null,
      formValidAfterClick: typeof output.formValidAfterClick === "boolean"
        ? output.formValidAfterClick : null,
      emailPresentAfterClick: typeof output.emailPresentAfterClick === "boolean"
        ? output.emailPresentAfterClick : null,
      passwordPresentAfterClick: typeof output.passwordPresentAfterClick === "boolean"
        ? output.passwordPresentAfterClick : null,
      protectedPathIndex: Number.isInteger(output.protectedPathIndex) &&
        Number(output.protectedPathIndex) >= 0 &&
        Number(output.protectedPathIndex) < protectedPaths.length
        ? output.protectedPathIndex : null,
      protectedChecks: Array.isArray(output.protectedChecks)
        ? output.protectedChecks.slice(0, protectedPaths.length).flatMap((raw, index) => {
          if (!raw || typeof raw !== "object" || Array.isArray(raw)) return [];
          const item = raw as Record<string, unknown>;
          if (item.path !== protectedPaths[index] ||
              !Number.isInteger(item.status) || Number(item.status) < 100 ||
              Number(item.status) > 599 || typeof item.remainedProtected !== "boolean") return [];
          return [{ path: protectedPaths[index], status: item.status,
            remainedProtected: item.remainedProtected }];
        }) : [],
      reactErrorCodes: Array.isArray(output.reactErrorCodes)
        ? output.reactErrorCodes.filter((code): code is number =>
          Number.isInteger(code) && code >= 0 && code <= 999).slice(0, 5) : [],
      authPostStatus: Number.isInteger(output.authPostStatus) &&
        Number(output.authPostStatus) >= 100 && Number(output.authPostStatus) <= 599
        ? output.authPostStatus : null,
      reason: "Contained authenticated read check did not complete",
    };
  }
  const parseChecks = (raw: unknown, kind: "anonymous" | "authenticated") => {
    if (!Array.isArray(raw) || raw.length !== protectedPaths.length)
      throw new Error("Authenticated worker access matrix malformed");
    return raw.map((item, index) => {
      if (!item || typeof item !== "object" || Array.isArray(item))
        throw new Error("Authenticated worker access matrix malformed");
      const check = item as Record<string, unknown>;
      if (check.path !== protectedPaths[index] ||
          (check.status !== null && (!Number.isInteger(check.status) || Number(check.status) < 100 || Number(check.status) > 599)))
        throw new Error("Authenticated worker access matrix malformed");
      const decision = kind === "anonymous" ? check.redirectedToLogin : check.remainedProtected;
      if (decision !== true) throw new Error("Authenticated worker reported an incomplete access matrix");
      return kind === "anonymous"
        ? { path: protectedPaths[index], status: check.status, redirectedToLogin: true }
        : { path: protectedPaths[index], status: check.status, remainedProtected: true };
    });
  };
  const anonymous = parseChecks(output.anonymous, "anonymous");
  const authenticated = parseChecks(output.authenticated, "authenticated");
  if (output.authPostAttempts !== 1 ||
      !Number.isInteger(output.authPostStatus) || Number(output.authPostStatus) < 200 ||
      Number(output.authPostStatus) >= 300 ||
      anonymous.some(item => ![302, 303, 307, 308].includes(Number(item.status))) ||
      authenticated.some(item => item.status !== 200))
    throw new Error("Authenticated worker reported an incomplete access matrix");
  return { outcome: "completed", accountRef, authPostAttempts: 1,
    authPostStatus: output.authPostStatus, anonymous, authenticated };
}

export async function runAuthReadScan(
  configFile: string, approvalFile: string, credentialFile: string,
  accountRef: string, loginPath: string, protectedPaths: string[],
  authEndpoint: string, authBodyProfile: string,
  formLabels: { emailLabel?: string; passwordLabel?: string; submitName?: string } = {},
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
  let tokenUrl: URL;
  try { tokenUrl = new URL(authEndpoint); }
  catch { throw new ConfigValidationError("Invalid authentication endpoint URL"); }
  if (tokenUrl.protocol !== "https:" || tokenUrl.username || tokenUrl.password || tokenUrl.hash ||
      !config.scope.allowedOrigins.includes(tokenUrl.origin) ||
      !["supabase-password-json", "password-json"].includes(authBodyProfile) ||
      (authBodyProfile === "supabase-password-json" &&
        (!tokenUrl.hostname.endsWith(".supabase.co") ||
         tokenUrl.pathname !== "/auth/v1/token" ||
         tokenUrl.search !== "?grant_type=password")) ||
      (authBodyProfile === "password-json" && tokenUrl.search !== ""))
    throw new ConfigValidationError("Authentication endpoint/profile must be exact, HTTPS, and scoped");
  const safeLabel = (value: string | undefined) => value === undefined ||
    (value.length > 0 && value.length <= 100 && !/[\x00-\x1f\x7f]/.test(value));
  if (!safeLabel(formLabels.emailLabel) || !safeLabel(formLabels.passwordLabel) ||
      !safeLabel(formLabels.submitName))
    throw new ConfigValidationError("Authentication form labels must be short printable text");
  const formLocators = {
    email: formLabels.emailLabel
      ? { kind: "label", name: formLabels.emailLabel }
      : { kind: "input-type", name: "email" },
    password: formLabels.passwordLabel
      ? { kind: "label", name: formLabels.passwordLabel }
      : { kind: "input-type", name: "password" },
    submit: formLabels.submitName
      ? { kind: "role-button", name: formLabels.submitName }
      : { kind: "submit-button", name: "submit" },
  };
  for (const method of ["OPTIONS", "POST"] as const) {
    const check = evaluateApproval({ approval, targetUrl: tokenUrl.toString(),
      environment: "staging", requestedMode: "authenticated-read",
      requestedMethod: method, authenticated: true,
      requestedTestAccountRef: accountRef,
      deeperScanningEnabled: true, requiresExternalEgress: true,
      requestedLimits: { maxRequests: config.scope.maxRequests, maxDurationMs: config.scope.maxDurationMs },
    });
    if (!check.allowed) throw new ConfigValidationError(`${check.code}: ${check.reason}`);
  }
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
      authSpec: { loginPath, protectedPaths, accountRef,
        authEndpoint: tokenUrl.toString(), authBodyProfile, formLocators },
      tokenSha256: createHash("sha256").update(token).digest("hex"),
    }), { mode: 0o600 });
    await writeFile(path.join(jobDir, "token"), token, { mode: 0o600 });
    await podman(["network", "create", "--internal", internalNet]); internalCreated = true;
    await podman(["network", "create", externalNet]); externalCreated = true;
    await podman(["run", "-d", "--name", brokerName, "--network", internalNet,
      ...brokerDnsArgs(),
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
    if (worker.code !== 0) throw new Error("Authenticated worker failed");
    const projected = projectAuthReadResult(output, accountRef, protectedPaths);
    const outputPath = path.join(artifactRoot, `auth-read-${suffix}.json`);
    await writeFile(outputPath, JSON.stringify({
      runId: job.runId, approvalId: approval.approvalId,
      targetOrigin: target.origin, result: projected,
    }, null, 2), { flag: "wx", mode: 0o600 });
    return { ...projected, outputPath };
  } finally {
    await podman(["rm", "-f", browserName], true).catch(() => {});
    if (brokerCreated) await podman(["rm", "-f", brokerName], true).catch(() => {});
    if (externalCreated) await podman(["network", "rm", externalNet], true).catch(() => {});
    if (internalCreated) await podman(["network", "rm", internalNet], true).catch(() => {});
    if (path.dirname(jobDir) === artifactRoot) await rm(jobDir, { recursive: true, force: true });
    const [containers, networks] = await Promise.all([
      podman(["ps", "-a", "--format", "{{.Names}}"], true),
      podman(["network", "ls", "--format", "{{.Name}}"], true),
    ]);
    if (containers.code !== 0 || networks.code !== 0 ||
        containers.stdout.includes(suffix) || networks.stdout.includes(suffix))
      throw new Error("Authenticated read cleanup could not be verified; inspect Podman resources before retrying");
  }
}
