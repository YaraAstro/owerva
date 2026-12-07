# T32 contained authenticated read progress, 2026-12-05

## Implemented path

`scan-auth-read` accepts a bounded staging config, a current `authenticated-read` ApprovalRecord, an approved account reference, login and protected paths, and a local credential file. The credential file is mounted into the browser worker only; it is absent from the broker registration, CLI arguments, report, and saved evidence. The browser worker uses a fresh context without screenshots, tracing, or storage-state export. The broker permits one approved Supabase password-login POST per job and rejects other POST paths and replays. The body is limited to email, password, and the installed Supabase client's empty `gotrue_meta_security` object. The CLI projects only validated path/status/decision fields from worker output.

Before creating containers, the CLI now requires exactly one scoped HTTPS Supabase auth origin and checks the approval for both its CORS OPTIONS preflight and password POST, including the account reference. A missing auth origin or method fails before a live request.

The anonymous path check fetches each protected URL through the broker and verifies a redirect to the specified login path. This avoids Chromium's failure to follow a broker-fulfilled 307 in the first attempt. The authenticated path enters the credential in the form and attempts read-only GETs of the protected routes. GET transport resets receive at most one additional DNS/IP-checked attempt, which consumes another request from the job budget. POST is never retried.

Focused broker, browser route, and output-boundary tests passed: 16 tests in three files. The CLI, broker, and browser worker TypeScript builds passed. The local Podman broker and browser images were rebuilt after the initial implementation; the latest Supabase-body and output changes still require fresh images before a final live run.

A later full workspace build passed (26 projects). The full local suite had 115 passing and 49 failing tests across browser-dependent fixture suites. The default sandbox Playwright cache has no browsers; pointing Playwright at the installed local cache resolves binary discovery, but Chromium with this project's required `chromiumSandbox: true` exits during launch on this Windows runner. A direct launch without that flag works, while a direct launch with it exits before page creation. The browser fixture failures therefore do not verify the new code either way. The 16 focused tests still pass; the browser-heavy suite needs a Linux or contained runner with the sandbox enabled.

## Contained staging observations

The owner authorized use of the supplied admin credential in chat. A short-lived owner staging approval allowed the Elandro origin, its observed Supabase origin, GET/OPTIONS/one password POST, 100 total requests, 10 MB, and 180 seconds. The local credential file was deleted after each attempted run and did not enter Git or the scan artifacts. Each job removed its temporary broker/browser containers and networks.

The anonymous broker checks reached the expected `/admin/login` redirects. The browser login page loaded, but the form did not navigate after submit. Diagnostics found no auth POST attempt. At 10 requests/second the broker denied a burst of login-page assets. Raising only the per-second ceiling to 100 exposed intermittent socket hangups while fetching first-party Next.js JavaScript chunks; several script requests were blocked, leaving the login page without its submit behavior. The broker now has a tested, budget-counted single GET retry, but the next live run was **not executed**: automatic approval review returned a usage-limit failure. This was a review-service failure, not a security finding or a rejected authorization decision.

Read-only source inspection of the installed Supabase Auth client found that `signInWithPassword` sends `gotrue_meta_security: {}` with email and password. The broker's earlier two-field JSON check would have rejected that real request. The narrow validator and fixture test now accept the empty object and reject a nonempty metadata object. This correction has not yet been exercised against the live site.

## Completion status

T32 is **incomplete**. A contained authenticated sign-in and protected-route access matrix have not passed. When automatic approval review is available, rebuild the local broker and browser images from the updated bundles, create a fresh short-lived approval, and rerun the bounded command. Record only validated decisions and confirm the temporary credential file and job resources are removed. The site's single admin role does not prove cross-role denial, ownership rules, or session expiry. Synthetic write checks still require disposable data and separate authorization with cleanup.

For an owner-operated retry while agent-side Podman approval is unavailable, run `.\scripts\run-t32-auth-read.ps1` in PowerShell from the repository root. The script builds the current workspace and images, creates a fresh one-hour approval, prompts for the admin password with hidden input, runs the bounded read check, and deletes the credential file in `finally`. Share only its final JSON or error output, never the password. A successful exit still needs its reported anonymous redirects and authenticated 200 results inspected before T32 can be checked off.

This T32 work does not close the other T13–T32 gaps: broader T20–T21 scenarios and manual screen-reader review, T23 consent/policy coverage, and active ZAP coverage limits remain on the [gap list](../prior-ticket-gap-report.md). The bounded contained TLS and ZAP validations are recorded separately in the [T31 record](./t31-contained-passive-validation-2026-12-04.md).

## 2026-12-06 contained retry

After automatic approval review became available, the local broker and browser images were refreshed with the latest T32 code and a new one-hour approval was issued. The contained command checked the anonymous redirects, then attempted the login page. It returned exit 3 with `scanner-error` at `open-login` after 18 intercepted browser requests, before any credential submission or protected-route result. The coarse worker output does not establish the specific failed request; another diagnostic is needed before a meaningful retry. The temporary credential file was removed. Podman showed no running scan containers and no `ow_auth_` networks after cleanup. T32 remains incomplete.

A second bounded retry with safe failure classification also stopped at `open-login` after 18 intercepted requests; its category was `browser-timeout`. The secret file was again removed. This narrows the symptom to login navigation failing to reach `DOMContentLoaded` within the worker's 20-second navigation limit; it does not prove whether a specific first-party resource, broker concurrency, or remote response delay caused the stall. The next change should instrument or bound those asset fetches before another live attempt.

The login navigation timeout was raised to 45 seconds within the existing 180-second job budget. The next contained run reached `await-post-login` after 37 intercepted requests, then returned `not-tested` with a `transport` category. It did not produce a protected-route decision. The change confirms the earlier 20-second navigation ceiling contributed to the first failure, while brokered asset transport remains incomplete. The credential file was deleted after the run.

The broker now has a six-request upstream concurrency gate and a bounded waiting queue. Two gate tests and the existing eight broker tests pass. This is a response to the observed asset burst; no live result with the new gate exists yet.

The first contained live run with that gate passed the anonymous phase and reached `await-post-login`, then timed out after 36 intercepted requests. It returned no protected-route decision. The temporary credential file was removed. A status-only count of the exact approved Supabase auth POST is needed to distinguish a failed login request from a client navigation failure.

The worker now records only the request count and HTTP status for the exact scoped Supabase password endpoint. The CLI rejects malformed counts and statuses and never projects request bodies, tokens, or raw failure reasons. The owner-run script now copies `fetch-gate.js` into the broker image bundle so a rebuilt image includes its imported module. The browser and CLI compile; 15 focused output-boundary, gate, and broker tests pass. No live authenticated run with this diagnostic has completed yet, so the previous timeout's auth POST status remains unknown. The temporary credential file is absent.

Rootless Podman was reachable. The broker and browser worker images rebuilt successfully from those updated bundles. This validates the local image build, not the site authorization result; no credential or contained browser job was used during the build.

## 2026-12-07 next read-only check

The owner-run PowerShell script parses without syntax errors, its temporary credential file is absent, and the focused output-boundary, browser-route, and broker suite passes 19 tests. The owner has been asked to run the script and enter the test admin password only at its hidden local prompt, then return the sanitized final result. No new authenticated access result is claimed until that output is inspected. The next decision depends on the status-only auth POST telemetry and protected-route matrix from that run.
