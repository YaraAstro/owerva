import { readFile } from "node:fs/promises";
import { runApprovedBrowserSession } from "@owerva/browser";
import { ApprovalRecord, WorkerJobPayload } from "@owerva/schema";
import { BudgetTracker, createScopePolicy, evaluateApproval, hashApprovalRecord } from "@owerva/scope";
import { createBrokerTransport } from "./index.js";

type AuthSpec = {
  loginPath: string;
  protectedPaths: string[];
  accountRef: string;
  authEndpoint: string;
  authBodyProfile: "supabase-password-json" | "password-json";
  formLocators: {
    email: { kind: "label" | "input-type"; name: string };
    password: { kind: "label" | "input-type"; name: string };
    submit: { kind: "role-button" | "submit-button"; name: string };
  };
};

function safePath(value: unknown): value is string {
  return typeof value === "string" && /^\/[a-zA-Z0-9/_-]*$/.test(value) &&
    !value.includes("//") && value.length <= 200;
}

export function parseAuthSpec(input: unknown): AuthSpec {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("Invalid auth spec");
  const spec = input as Record<string, unknown>;
  if (Object.keys(spec).sort().join(",") !== "accountRef,authBodyProfile,authEndpoint,formLocators,loginPath,protectedPaths" ||
      !safePath(spec.loginPath) || !Array.isArray(spec.protectedPaths) ||
      spec.protectedPaths.length < 1 || spec.protectedPaths.length > 3 ||
      !spec.protectedPaths.every(safePath) ||
      typeof spec.accountRef !== "string" || !/^[a-zA-Z0-9._-]{3,64}$/.test(spec.accountRef) ||
      !["supabase-password-json", "password-json"].includes(String(spec.authBodyProfile)))
    throw new Error("Invalid auth spec");
  let endpoint: URL;
  try { endpoint = new URL(String(spec.authEndpoint)); }
  catch { throw new Error("Invalid auth endpoint"); }
  if (endpoint.protocol !== "https:" || endpoint.username || endpoint.password || endpoint.hash ||
      endpoint.toString() !== spec.authEndpoint ||
      (spec.authBodyProfile === "supabase-password-json" &&
        (!endpoint.hostname.endsWith(".supabase.co") || endpoint.pathname !== "/auth/v1/token" ||
         endpoint.search !== "?grant_type=password")) ||
      (spec.authBodyProfile === "password-json" && endpoint.search !== ""))
    throw new Error("Invalid auth endpoint");
  if (!spec.formLocators || typeof spec.formLocators !== "object" ||
      Array.isArray(spec.formLocators)) throw new Error("Invalid auth form locators");
  const form = spec.formLocators as Record<string, unknown>;
  if (Object.keys(form).sort().join(",") !== "email,password,submit")
    throw new Error("Invalid auth form locators");
  for (const field of ["email", "password", "submit"] as const) {
    const raw = form[field];
    if (!raw || typeof raw !== "object" || Array.isArray(raw))
      throw new Error("Invalid auth form locator");
    const locator = raw as Record<string, unknown>;
    const kinds = field === "submit" ? ["role-button", "submit-button"] : ["label", "input-type"];
    if (Object.keys(locator).sort().join(",") !== "kind,name" ||
        !kinds.includes(String(locator.kind)) || typeof locator.name !== "string" ||
        locator.name.length < 1 || locator.name.length > 100 ||
        /[\x00-\x1f\x7f]/.test(locator.name) ||
        (locator.kind === "input-type" && locator.name !== field) ||
        (locator.kind === "submit-button" && locator.name !== "submit"))
      throw new Error("Invalid auth form locator");
  }
  const emailLocator = form.email as { kind: string; name: string };
  const passwordLocator = form.password as { kind: string; name: string };
  if (emailLocator.kind === passwordLocator.kind &&
      emailLocator.name === passwordLocator.name)
    throw new Error("Credential fields require distinct locators");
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
  const spec = parseAuthSpec(registration.authSpec);
  if (job.workerType !== "browser" || job.requestedMode !== "authenticated-read" ||
      job.deeperScanningEnabled !== true || job.config.scope.mode !== "staging" ||
      job.requestedTestAccountRef !== spec.accountRef ||
      job.approvalSnapshot.record.approvalId !== approval.approvalId ||
      hashApprovalRecord(approval) !== job.approvalSnapshot.approvalDigest)
    throw new Error("Unapproved authenticated read job");
  const origin = new URL(job.config.target.baseUrl).origin;
  if (!job.config.scope.allowedOrigins.includes(new URL(spec.authEndpoint).origin))
    throw new Error("Auth endpoint outside job scope");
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
    authPostUrl: spec.authEndpoint,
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
  if (anonymous.some(check => !check.redirectedToLogin))
    return { outcome: "not-tested", phase: "anonymous", reason: "Anonymous access differed from expected redirect" };
  let authStep = "open-login";
  let authPostAttempts = 0;
  let authPostStatus: number | null = null;
  let firstPartyScriptsRequested = 0;
  let firstPartyScriptsLoaded = 0;
  let firstPartyScriptsHttpError = 0;
  let firstPartyScriptsFailed = 0;
  let submitButtonVisible: boolean | null = null;
  let submitButtonEnabled: boolean | null = null;
  let submitClickCompleted = false;
  let submitEventObserved: boolean | null = null;
  let loginFormBusyAfterClick: boolean | null = null;
  let loginAlertVisible: boolean | null = null;
  let loginLoadObserved = false;
  let formValidBeforeClick: boolean | null = null;
  let formValidAfterClick: boolean | null = null;
  let emailPresentAfterClick: boolean | null = null;
  let passwordPresentAfterClick: boolean | null = null;
  const protectedChecks: Array<{ path: string; status: number | null; remainedProtected: boolean }> = [];
  let protectedPathIndex: number | null = null;
  const authenticated = await runApprovedBrowserSession({
    run: async page => {
      const isFirstPartyScript = (raw: string, resourceType: string) => {
        try { return resourceType === "script" && new URL(raw).origin === origin; }
        catch { return false; }
      };
      const isApprovedAuthPost = (raw: string, method: string) => {
        try { const url = new URL(raw); return method === "POST" &&
          url.toString() === spec.authEndpoint; }
        catch { return false; }
      };
      page.on("request", request => {
        if (isApprovedAuthPost(request.url(), request.method())) authPostAttempts += 1;
        if (isFirstPartyScript(request.url(), request.resourceType())) firstPartyScriptsRequested += 1;
      });
      page.on("response", response => {
        if (isApprovedAuthPost(response.url(), response.request().method())) authPostStatus = response.status();
        if (isFirstPartyScript(response.url(), response.request().resourceType())) {
          if (response.status() >= 400) firstPartyScriptsHttpError += 1;
          else firstPartyScriptsLoaded += 1;
        }
      });
      page.on("requestfailed", request => {
        if (isFirstPartyScript(request.url(), request.resourceType())) firstPartyScriptsFailed += 1;
      });
      await page.goto(loginUrl, { waitUntil: "domcontentloaded", timeout: 45_000 });
      authStep = "await-login-load";
      loginLoadObserved = await page.waitForLoadState("load", { timeout: 15_000 })
        .then(() => true, () => false);
      const emailField = spec.formLocators.email.kind === "label"
        ? page.getByLabel(spec.formLocators.email.name, { exact: true })
        : page.locator('input[type="email"]');
      const passwordField = spec.formLocators.password.kind === "label"
        ? page.getByLabel(spec.formLocators.password.name, { exact: true })
        : page.locator('input[type="password"]');
      authStep = "fill-email";
      await emailField.fill(email);
      authStep = "fill-password";
      await passwordField.fill(password);
      const submitButton = spec.formLocators.submit.kind === "role-button"
        ? page.getByRole("button", { name: spec.formLocators.submit.name, exact: true })
        : page.locator('button[type="submit"]');
      submitButtonVisible = await submitButton.isVisible();
      submitButtonEnabled = await submitButton.isEnabled();
      const isSubmitControl = await submitButton.evaluate(element =>
        (element instanceof HTMLButtonElement || element instanceof HTMLInputElement) &&
        element.type === "submit");
      if (!isSubmitControl) throw new Error("Selected control is not a form submit button");
      const fieldValuesPresent = await Promise.all([emailField, passwordField].map(field =>
        field.evaluate(element => element instanceof HTMLInputElement && element.value.length > 0)));
      formValidBeforeClick = await submitButton.evaluate(button => {
        const form = button.closest("form");
        return Boolean(form && form.checkValidity());
      }) && fieldValuesPresent.every(Boolean);
      if (!formValidBeforeClick) throw new Error("Login form invalid before submit");
      // A non-hydrated form must never fall back to a native GET with credentials.
      await submitButton.evaluate(button => {
        const form = button.closest("form");
        if (!form) throw new Error("Login submit button has no form");
        form.addEventListener("submit", event => {
          form.dataset.owervaSubmitObserved = "true";
          event.preventDefault();
        });
      });
      authStep = "submit-login";
      await submitButton.click({ timeout: 20_000, noWaitAfter: true });
      submitClickCompleted = true;
      authStep = "await-post-login";
      try {
        await page.waitForURL(url => url.pathname !== spec.loginPath, { timeout: 20_000 });
      } catch (error) {
        submitEventObserved = await submitButton.evaluate(button =>
          button.closest("form")?.dataset.owervaSubmitObserved === "true").catch(() => null);
        loginFormBusyAfterClick = await submitButton.evaluate(button =>
          button.closest("form")?.getAttribute("aria-busy") === "true").catch(() => null);
        loginAlertVisible = await page.getByRole("alert").first().isVisible().catch(() => null);
        const after = await submitButton.evaluate(button => {
          const form = button.closest("form");
          return {
            valid: form?.checkValidity() ?? false,
          };
        }).catch(() => null);
        formValidAfterClick = after?.valid ?? null;
        emailPresentAfterClick = await emailField.evaluate(element =>
          element instanceof HTMLInputElement && element.value.length > 0).catch(() => null);
        passwordPresentAfterClick = await passwordField.evaluate(element =>
          element instanceof HTMLInputElement && element.value.length > 0).catch(() => null);
        throw error;
      }
      for (const [index, path] of spec.protectedPaths.entries()) {
        authStep = "read-protected";
        protectedPathIndex = index;
        // The access decision is the final main-document response and destination.
        // Client scripts may keep DOMContentLoaded pending after those are known.
        const response = await page.goto(new URL(path, origin).toString(), { waitUntil: "commit", timeout: 20_000 });
        protectedChecks.push({ path, status: response?.status() ?? null,
          remainedProtected: new URL(page.url()).pathname === path });
      }
      return protectedChecks;
    },
  }, scope, scope.budget.signal);
  const failureCategory = authenticated.outcome === "completed" ? undefined :
    authenticated.reason.startsWith("Request rate budget exceeded") ? "rate-limit" :
    authenticated.reason.startsWith("Transport error") ? "transport" :
    authenticated.reason.startsWith("Duration budget exceeded") ? "duration-budget" :
    authenticated.reason.startsWith("Origin ") ? "scope" :
    authenticated.reason.includes("net::ERR_NAME_NOT_RESOLVED") ? "browser-dns" :
    authenticated.reason.includes("net::ERR_CONNECTION_RESET") ? "browser-connection-reset" :
    authenticated.reason.includes("Timeout") ? "browser-timeout" :
    authenticated.reason.includes("Login form invalid before submit") ? "form-invalid" :
    authenticated.outcome;
  if (authenticated.outcome !== "completed") return { outcome: authenticated.outcome, phase: "authenticated",
    step: authStep, interceptedRequests: authenticated.interceptedRequests,
    authPostAttempts, authPostStatus,
    firstPartyScriptsRequested, firstPartyScriptsLoaded,
    firstPartyScriptsHttpError, firstPartyScriptsFailed,
    submitButtonVisible, submitButtonEnabled, submitClickCompleted,
    submitEventObserved, loginFormBusyAfterClick, loginAlertVisible,
    loginLoadObserved, formValidBeforeClick, formValidAfterClick,
    emailPresentAfterClick, passwordPresentAfterClick,
    protectedPathIndex, protectedChecks,
    failureCategory,
    pageErrorCount: authenticated.pageErrors?.length ?? 0,
    reactErrorCodes: (authenticated.pageErrors ?? []).flatMap(message => {
      const match = /(?:Minified React error #|react\.dev\/errors\/)(\d{1,3})/.exec(message);
      return match ? [Number(match[1])] : [];
    }).slice(0, 5),
    reason: "Authenticated journey did not complete" };
  const passed = authPostAttempts === 1 && authPostStatus !== null &&
    authPostStatus >= 200 && authPostStatus < 300 &&
    anonymous.every(check => check.redirectedToLogin) &&
    authenticated.value.every(check => check.remainedProtected && check.status === 200);
  return { outcome: passed ? "completed" : "not-tested", accountRef: spec.accountRef,
    authPostAttempts, authPostStatus,
    anonymous, authenticated: authenticated.value,
    reason: passed ? undefined : "Access matrix differed from expected redirect/allow rules" };
}
