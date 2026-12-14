import { describe, expect, it } from "vitest";
import { projectAuthReadResult } from "../apps/cli/dist/auth-read.js";

describe("T32 authenticated read output boundary", () => {
  it("projects only verified access decisions and drops unexpected worker fields", () => {
    const output = projectAuthReadResult({
      outcome: "completed", accountRef: "forged", accessToken: "fixture-secret",
      authPostAttempts: 1, authPostStatus: 200,
      anonymous: [{ path: "/admin", status: 307, redirectedToLogin: true, cookie: "fixture-secret" }],
      authenticated: [{ path: "/admin", status: 200, remainedProtected: true, body: "fixture-secret" }],
    }, "admin-test", ["/admin"]);
    expect(output).toEqual({ outcome: "completed", accountRef: "admin-test",
      authPostAttempts: 1, authPostStatus: 200,
      anonymous: [{ path: "/admin", status: 307, redirectedToLogin: true }],
      authenticated: [{ path: "/admin", status: 200, remainedProtected: true }] });
    expect(JSON.stringify(output)).not.toContain("fixture-secret");
  });

  it("rejects a mismatched path or a non-redirect anonymous result", () => {
    const valid = { outcome: "completed", authPostAttempts: 1, authPostStatus: 200,
      anonymous: [{ path: "/admin", status: 307, redirectedToLogin: true }],
      authenticated: [{ path: "/admin", status: 200, remainedProtected: true }] };
    expect(() => projectAuthReadResult({ ...valid,
      authenticated: [{ path: "/admin/orders", status: 200, remainedProtected: true }] },
    "admin-test", ["/admin"])).toThrow();
    expect(() => projectAuthReadResult({ ...valid,
      anonymous: [{ path: "/admin", status: 200, redirectedToLogin: true }] },
    "admin-test", ["/admin"])).toThrow();
  });

  it("refuses completed access claims without one successful approved login POST", () => {
    const valid = { outcome: "completed",
      anonymous: [{ path: "/admin", status: 307, redirectedToLogin: true }],
      authenticated: [{ path: "/admin", status: 200, remainedProtected: true }] };
    expect(() => projectAuthReadResult({ ...valid, authPostAttempts: 0,
      authPostStatus: null }, "admin-test", ["/admin"])).toThrow();
    expect(() => projectAuthReadResult({ ...valid, authPostAttempts: 2,
      authPostStatus: 200 }, "admin-test", ["/admin"])).toThrow();
    expect(() => projectAuthReadResult({ ...valid, authPostAttempts: 1,
      authPostStatus: 401 }, "admin-test", ["/admin"])).toThrow();
  });

  it("does not copy raw worker failure reasons or tokens", () => {
    const output = projectAuthReadResult({ outcome: "not-tested", phase: "authenticated",
      step: "await-post-login", failureCategory: "transport", interceptedRequests: 24,
      authPostAttempts: 1, authPostStatus: 400,
      firstPartyScriptsRequested: 5, firstPartyScriptsLoaded: 3,
      firstPartyScriptsHttpError: 1, firstPartyScriptsFailed: 1, pageErrorCount: 2,
      submitButtonVisible: true, submitButtonEnabled: true, submitClickCompleted: false,
      submitEventObserved: true, loginFormBusyAfterClick: false,
      loginAlertVisible: true, reactErrorCodes: [418, "fixture-secret", -1, 1000],
      loginLoadObserved: true, formValidBeforeClick: true,
      formValidAfterClick: false, emailPresentAfterClick: false,
      passwordPresentAfterClick: false,
      protectedPathIndex: 1,
      protectedChecks: [{ path: "/admin", status: 200, remainedProtected: true,
        body: "fixture-secret" }, { path: "/unapproved", status: 200,
        remainedProtected: true, body: "fixture-secret" }],
      reason: "fixture-secret", token: "fixture-secret" }, "admin-test", ["/admin"]);
    expect(JSON.stringify(output)).not.toContain("fixture-secret");
    expect(output).toMatchObject({ outcome: "not-tested", phase: "authenticated",
      failureCategory: "transport", interceptedRequests: 24,
      authPostAttempts: 1, authPostStatus: 400,
      firstPartyScriptsRequested: 5, firstPartyScriptsLoaded: 3,
      firstPartyScriptsHttpError: 1, firstPartyScriptsFailed: 1, pageErrorCount: 2,
      submitButtonVisible: true, submitButtonEnabled: true, submitClickCompleted: false,
      submitEventObserved: true, loginFormBusyAfterClick: false,
      loginAlertVisible: true, reactErrorCodes: [418],
      loginLoadObserved: true, formValidBeforeClick: true,
      formValidAfterClick: false, emailPresentAfterClick: false,
      passwordPresentAfterClick: false, protectedPathIndex: null,
      protectedChecks: [{ path: "/admin", status: 200, remainedProtected: true }] });
  });

  it("drops malformed auth POST telemetry", () => {
    const output = projectAuthReadResult({ outcome: "scanner-error", phase: "authenticated",
      authPostAttempts: 101, authPostStatus: "200",
      firstPartyScriptsRequested: "4", firstPartyScriptsLoaded: -1,
      firstPartyScriptsFailed: 1001, pageErrorCount: "fixture-secret",
      body: "fixture-secret" }, "admin-test", ["/admin"]);
    expect(output).toMatchObject({ authPostAttempts: undefined, authPostStatus: null });
    expect(output).toMatchObject({ firstPartyScriptsRequested: undefined,
      firstPartyScriptsLoaded: undefined, firstPartyScriptsFailed: undefined,
      pageErrorCount: undefined });
    expect(JSON.stringify(output)).not.toContain("fixture-secret");
  });

  it("reports repeated auth attempts without exposing their requests", () => {
    const output = projectAuthReadResult({ outcome: "not-tested", phase: "authenticated",
      authPostAttempts: 2, authPostStatus: null, requests: "fixture-secret" }, "admin-test", ["/admin"]);
    expect(output).toMatchObject({ authPostAttempts: 2, authPostStatus: null });
    expect(JSON.stringify(output)).not.toContain("fixture-secret");
  });
});
