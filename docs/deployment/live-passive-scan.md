# Contained passive staging scan

`scan-live` runs `runAudit` inside the rootless Podman browser worker. The CLI creates a temporary internal worker network and a separate outward broker network. Only the broker joins both. Browser HTTP requests go through the job-token broker, which checks the approval, origin, method, DNS/IP, and budgets. The worker writes the run manifest, result, crawl ledger, and evidence to `artifacts/` on the host. Temporary registration and token files are removed when the command finishes.

## Prerequisites

- Rootless Podman works (`podman info --format '{{.Host.Security.Rootless}}'` prints `true`).
- `localhost/owerva-egress-broker:local` and `localhost/owerva-browser-worker:local` are built from the current source and production bundles. Rebuild the browser image after changing the worker or core packages. On this Podman runtime, use its default seccomp profile as the CLI does; the Docker-oriented custom profile prevents Node startup.
- A staging config file and a current `ApprovalRecord` JSON file are available. The approval must identify the owner, document written permission, allow passive external egress for the exact HTTPS origin, and remain unexpired. The [v1 owner decision rules](../security/p3-review-status.md) apply while independent review is pending.

Example config (`staging.json`):

```json
{
  "version": 1,
  "profile": "quick",
  "target": { "baseUrl": "https://your-staging.example/" },
  "scope": {
    "mode": "staging",
    "allowedOrigins": ["https://your-staging.example"],
    "maxPages": 1,
    "maxDepth": 0,
    "maxRequests": 40,
    "maxDurationMs": 90000,
    "maxBytes": 5000000
  },
  "browsers": ["chromium"],
  "viewports": [{ "width": 375, "height": 812 }],
  "auditors": [
    "navigation",
    "responsive",
    "security",
    "discoverability",
    "compatibility"
  ],
  "evidence": { "screenshots": "always" }
}
```

Run:

```powershell
node apps/cli/dist/index.js scan-live --config staging.json --approval approval.json --format json
```

The command accepts HTTPS staging only: at most 3 pages, depth 2, 100 requests, 10 MB, 90 seconds, Chromium, and 2 viewports. It selects passive native checks. Any configured auditor outside that initial set receives explicit `not-tested` coverage. A `failed` check can produce a nonzero exit code even when the scan itself completes; inspect the report and its `artifactDir`. A page or request budget can stop later checks, which are also reported as `not-tested`. The ordinary `scan-hosted` command remains a static HTTP crawl.

This path does not enable active security scanning, authenticated writes, Lighthouse, axe, or the full browser matrix. Evidence is persisted under the reported `artifactDir`; the temporary approval registration is separate and removed after the run.

The [staging validation record](staging-validation-2026-12-01.md) contains the observed redirect, scope, and budget results, plus the unresolved JavaScript interaction failure.
