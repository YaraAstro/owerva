import { readFile } from "node:fs/promises";
import { runApprovedBrowserSession } from "@owerva/browser";
import { ApprovalRecord, WorkerJobPayload } from "@owerva/schema";
import { BudgetTracker, createScopePolicy, evaluateApproval, hashApprovalRecord } from "@owerva/scope";
import { createBrokerTransport } from "./index.js";

type AuthSpec = {
  loginPath: string;
  protectedPaths: string[];
  accountRef: string;
};

function safePath(value: unknown): value is string {
  return typeof value === "string" && /^\/[a-zA-Z0-9/_-]*$/.test(value) &&
    !value.includes("//") && value.length <= 200;
}

function parseSpec(input: unknown): AuthSpec {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("Invalid auth spec");
  const spec = input as Record<string, unknown>;
  if (Object.keys(spec).sort().join(",") !== "accountRef,loginPath,protectedPaths" ||
      !safePath(spec.loginPath) || !Array.isArray(spec.protectedPaths) ||
      spec.protectedPaths.length < 1 || spec.protectedPaths.length > 3 ||
      !spec.protectedPaths.every(safePath) ||
      typeof spec.accountRef !== "string" || !/^[a-zA-Z0-9._-]{3,64}$/.test(spec.accountRef))
    throw new Error("Invalid auth spec");
  return spec as AuthSpec;
}

/** Deliberately returns only path-level access decisions. No DOM, logs, cookies or tokens leave this worker. */
export async function runAuthReadJob() {
  const registrationFile = process.env.OWERA_BROWSER_JOB_FILE;
  const tokenFile = process.env.OWERA_BROKER_TOKEN_FILE;
  const credentialFile = process.env.OWERA_AUTH_CREDENTIAL_FILE;
  const brokerUrl = process.env.OWERA_EGRESS_BROKER;
  if (!registrationFile || !tokenFile || !credentialFile || !brokerUrl)
    throw new Error("Authenticated read worker requires job, broker and credential files");
  const registration = JSON.parse(await readFile(registrationFile, "utf8")) as Record<string, unknown>;
  const job = WorkerJobPayload.parse(registration.job);
  const approval = ApprovalRecord.parse(registration.liveApproval);
  const spec = parseSpec(registration.authSpec);
  if (job.workerType !== "browser" || job.requestedMode !== "authenticated-read" ||
      job.deeperScanningEnabled !== true || job.config.scope.mode !== "staging" ||
      job.requestedTestAccountRef !== spec.accountRef ||
      job.approvalSnapshot.record.approvalId !== approval.approvalId ||
      hashApprovalRecord(approval) !== job.approvalSnapshot.approvalDigest)
    throw new Error("Unapproved authenticated read job");
  const origin = new URL(job.config.target.baseUrl).origin;
  for (const path of [spec.loginPath, ...spec.protectedPaths]) {
    const check = evaluateApproval({
      approval: job.approvalSnapshot,
      targetUrl: new URL(path, origin).toString(),
      environment: "staging", requestedMode: "authenticated-read",
      requestedMethod: "GET", authenticated: true,
      requestedTestAccountRef: spec.accountRef,
      deeperScanningEnabled: true, requiresExternalEgress: true,
      lookupLiveApproval: id => id === approval.approvalId ? approval : undefined,
    });
    if (!check.allowed) throw new Error(`Auth path denied: ${check.code}`);
  }
  const rawCredential = JSON.parse(await readFile(credentialFile, "utf8")) as Record<string, unknown>;
  if (typeof rawCredential.email !== "string" || typeof rawCredential.password !== "string" ||
      !rawCredential.email.includes("@") || rawCredential.password.length < 1 ||
      Object.keys(rawCredential).sort().join(",") !== "email,password")
    throw new Error("Invalid credential file");
  const email = rawCredential.email;
  const password = rawCredential.password;
  const token = (await readFile(tokenFile, "utf8")).trim();
  const scope = {
    policy: createScopePolicy(job.config, { allowNonFixtureModes: true }),
    budget: new BudgetTracker(job.config.scope),
    brokerFetch: createBrokerTransport(brokerUrl, job.jobId, token),
    allowAuthLogin: true,
  };
  const loginUrl = new URL(spec.loginPath, origin).toString();
  const anonymous = [];
  try {
    for (const path of spec.protectedPaths) {
      const reserved = scope.budget.reserveRequest("navigation");
      if (!reserved.allowed) throw new Error("Anonymous request budget exhausted");
      const response = await scope.brokerFetch({
        url: new URL(path, origin), method: "GET", headers: {},
        signal: scope.budget.signal, maxResponseBytes: scope.budget.remainingBytes,
      });
      const counted = scope.budget.recordBytes(response.body.byteLength);
      if (!counted.allowed) throw new Error("Anonymous byte budget exhausted");
      const location = response.headers.location;
      const redirect = typeof location === "string" ? location : location?.[0];
      anonymous.push({ path, status: response.status,
        redirectedToLogin: Boolean(redirect && [302, 303, 307, 308].includes(response.status) &&
          new URL(redirect, origin).pathname === spec.loginPath) });
    }
  } catch {
    return { outcome: "not-tested", phase: "anonymous", reason: "Brokered anonymous check did not complete" };
  }
  let authStep = "open-login";
  const authNetwork: { method: string; status?: number; failure?: string }[] = [];
  const attemptedMethods: { method: string; origin: string; path: string }[] = [];
  const failedResources: { origin: string; path: string; failure: string }[] = [];
  const authenticated = await runApprovedBrowserSession({
    run: async page => {
      page.on("request", request => {
        if (!["POST", "OPTIONS"].includes(request.method())) return;
        try {
          const url = new URL(request.url());
          attemptedMethods.push({ method: request.method(), origin: url.origin, path: url.pathname });
        } catch { /* ignore malformed browser URL */ }
      });
      const isAuthEndpoint = (raw: string) => {
        try { const url = new URL(raw); return url.hostname.endsWith(".supabase.co") && url.pathname === "/auth/v1/token"; }
        catch { return false; }
      };
      page.on("response", response => {
        if (isAuthEndpoint(response.url())) authNetwork.push({ method: response.request().method(), status: response.status() });
      });
      page.on("requestfailed", request => {
        if (isAuthEndpoint(request.url())) authNetwork.push({ method: request.method(), failure: request.failure()?.errorText ?? "failed" });
        if (failedResources.length < 8) {
          try { const url = new URL(request.url()); failedResources.push({ origin: url.origin,
            path: url.pathname, failure: request.failure()?.errorText ?? "failed" }); }
          catch { /* ignore malformed browser URL */ }
        }
      });
      await page.goto(loginUrl, { waitUntil: "domcontentloaded", timeout: 20_000 });
      authStep = "fill-email";
      await page.locator('input[type="email"]').fill(email);
      authStep = "fill-password";
      await page.locator('input[type="password"]').fill(password);
      authStep = "submit-login";
      await page.locator('button[type="submit"]').click({ timeout: 20_000 });
      authStep = "await-post-login";
      await page.waitForURL(url => url.pathname !== spec.loginPath, { timeout: 20_000 });
      const checks = [];
      for (const path of spec.protectedPaths) {
        authStep = "read-protected";
        const response = await page.goto(new URL(path, origin).toString(), { waitUntil: "domcontentloaded", timeout: 20_000 });
        checks.push({ path, status: response?.status() ?? null,
          remainedProtected: new URL(page.url()).pathname === path });
      }
      return checks;
    },
  }, scope, scope.budget.signal);
  if (authenticated.outcome !== "completed") return { outcome: authenticated.outcome, phase: "authenticated",
    step: authStep, interceptedRequests: authenticated.interceptedRequests,
    authNetwork, attemptedMethods,
    failedResources,
    blockedReason: authenticated.reason.replace(/https?:\/\/\S+/g, "[url]").slice(0, 160),
    pageErrorCount: authenticated.pageErrors?.length ?? 0,
    reason: "Authenticated journey did not complete" };
  const passed = anonymous.every(check => check.redirectedToLogin) &&
    authenticated.value.every(check => check.remainedProtected && check.status === 200);
  return { outcome: passed ? "completed" : "not-tested", accountRef: spec.accountRef,
    anonymous, authenticated: authenticated.value,
    reason: passed ? undefined : "Access matrix differed from expected redirect/allow rules" };
}
