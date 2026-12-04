# T31 contained passive ZAP validation, 2026-12-04

## Scope and authorization

The site owner requested passive validation of `https://elandrofurntiture.netlify.app/` in this chat. The one-hour local record `artifacts/t31-passive-zap-approval.json` cites `CHAT-2026-12-02-ELANDRO-PASSIVE`, permits GET only, one page, five requests, 2 MB, 120 seconds, and uses the temporary owner staging decision while independent review is pending. The config is `artifacts/t31-passive-zap-config.json`. No authenticated action or active scan was authorized for this run.

## Implemented path

`scan-zap-passive` launches a rootless internal-network browser worker and a broker with the only external network attachment. The worker records approved GET responses into a bounded HAR, and the CLI verifies its SHA-256 and entry/byte counts. The broker and temporary networks are removed before ZAP starts. ZAP then imports the recording with `--network=none`, no host socket, a read-only root, non-root UID, limited memory, CPU, PIDs, scratch space, and time. Active scanning is omitted and reported as not tested. The command now checks that all three local images are cached before starting the capture.

## Evidence and outcome

- `pnpm build` passed. Focused HAR capture and ZAP adapter tests passed: 2 files, 9 tests. Focused ESLint and typechecks passed.
- A later full suite run initially failed browser launch in the restricted sandbox. With the host Playwright cache and normal browser process permissions, 153/156 tests passed; the three remaining CLI/Lighthouse failures traced to an incomplete local `jpeg-js` install. Reinstalling the locked pnpm tree restored its missing `index.js`. The complete post-repair suite passed **34 files, 156 tests**. These were local dependency/runtime issues.
- A rootless Podman `--network none` UID 1000 mount probe read and wrote the scanner scratch directory successfully.
- The first one-page attempt produced `artifacts/zap-passive-bde8a5ceb3.json`: one HAR entry, 103,013 bytes, SHA-256 `8083e7962418fdc3e2f62ccfa75979cb9168dc4710f5a29210e216d1fda0e4ae`. The CLI verified the recorded file against these values before deleting scratch.
- The scanner result was **not-tested / TIMEOUT** after 120 seconds because the pinned `ghcr.io/zaproxy/zaproxy:2.16.1` image was not cached and Podman was still pulling it. The artifact has zero ZAP report evidence. No scanner finding or clean scan can be inferred.
- After timeout, Podman had no remaining scan containers or `ow_zap_` networks. The raw HAR was removed with the temporary scratch directory.
- A repeat with the updated CLI stopped at image preflight with exit 2 and `Required contained worker image is not cached`, before another target request.

## Remaining T31 work

Pull the pinned ZAP image, rerun the same bounded command with a fresh approval record, inspect the generated report and evidence, and verify import/passive-scan behavior in the actual pinned image. Then decide separately how the optional TLS scanner can run through a contained network path; the existing testssl adapter remains fixture-tested only. Active scanning still requires its own authorization and containment validation.

## T32 context

The owner supplied an admin login URL. Anonymous GET requests to `/admin`, `/admin/dashboard`, `/admin/products`, and `/admin/orders` each returned HTTP 307 to `/admin/login`; the login page returned HTTP 200. These are anonymous observations only. Authenticated role behavior and disposable writes remain unverified. A password posted in chat was not used or saved; the owner was asked to rotate it and prepare a disposable test credential outside chat.
