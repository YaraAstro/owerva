# T31 contained passive ZAP validation, 2026-12-04

**Historical run:** the initial result used the former 2.16.1 pin. The owner requested ZAP 2.17.1 on 2026-12-05; its completed follow-up validation appears below.

## Scope and authorization

The site owner requested passive validation of `https://elandrofurntiture.netlify.app/` in this chat. The one-hour local record `artifacts/t31-passive-zap-approval.json` cites `CHAT-2026-12-02-ELANDRO-PASSIVE`, permits GET only, one page, five requests, 2 MB, 120 seconds, and uses the temporary owner staging decision while independent review is pending. The config is `artifacts/t31-passive-zap-config.json`. No authenticated action or active scan was authorized for this run.

## Implemented path

`scan-zap-passive` launches a rootless internal-network browser worker and a broker with the only external network attachment. The worker records approved GET responses into a bounded HAR, and the CLI verifies its SHA-256 and entry/byte counts. The broker and temporary networks are removed before ZAP starts. ZAP then imports the recording with `--network=none`, no host socket, a read-only root, non-root UID, limited memory, CPU, PIDs, scratch space, and time. Active scanning is omitted from this command and remains outside its coverage. The command checks that all three local images are cached before starting the capture.

## Evidence and outcome

- `pnpm build` passed. Focused HAR capture and ZAP adapter tests passed: 2 files, 9 tests. Focused ESLint and typechecks passed.
- A later full suite run initially failed browser launch in the restricted sandbox. With the host Playwright cache and normal browser process permissions, 153/156 tests passed; the three remaining CLI/Lighthouse failures traced to an incomplete local `jpeg-js` install. Reinstalling the locked pnpm tree restored its missing `index.js`. The complete post-repair suite passed **34 files, 156 tests**. These were local dependency/runtime issues.
- A rootless Podman `--network none` UID 1000 mount probe read and wrote the scanner scratch directory successfully.
- The first one-page attempt produced `artifacts/zap-passive-bde8a5ceb3.json`: one HAR entry, 103,013 bytes, SHA-256 `8083e7962418fdc3e2f62ccfa75979cb9168dc4710f5a29210e216d1fda0e4ae`. The CLI verified the recorded file against these values before deleting scratch.
- The scanner result was **not-tested / TIMEOUT** after 120 seconds because the pinned `ghcr.io/zaproxy/zaproxy:2.16.1` image was not cached and Podman was still pulling it. The artifact has zero ZAP report evidence. No scanner finding or clean scan can be inferred.
- After timeout, Podman had no remaining scan containers or `ow_zap_` networks. The raw HAR was removed with the temporary scratch directory.
- A repeat with the updated CLI stopped at image preflight with exit 2 and `Required contained worker image is not cached`, before another target request.

## Work remaining after the initial run

Pull the pinned ZAP image, rerun the same bounded command with a fresh approval record, inspect the generated report and evidence, and verify import/passive-scan behavior in the actual pinned image. Then decide separately how the optional TLS scanner can run through a contained network path; the existing testssl adapter remains fixture-tested only. Active scanning still requires its own authorization and containment validation.

## Follow-up with owner-requested ZAP 2.17.1, 2026-12-05

The owner requested the 2.17.1 image. Its official GHCR tag was verified and pulled into rootless Podman; the local amd64 image digest was `sha256:5ca82326d46caeb263d64ace43af453219ba1c86375017d079b315680e24e2d7`. The adapter metadata, notice, and pin test now use 2.17.1. The focused adapter build and eight tests passed.

The first 2.17.1 attempt captured one GET but ZAP exited before analysis because its home path was not writable under the read-only container. A network-none probe showed that ZAP needed writable ephemeral home space. A 512 MB tmpfs at `/home/zap/.ZAP`, with the image still read-only and UID 1000, allowed ZAP to initialize under the 1 GB container memory cap. The invocation now supplies that bounded mount.

The repeat `scan-zap-passive` run completed and saved `artifacts/zap-passive-46ef53f938.json`. It recorded one brokered GET (103,013 bytes, HAR SHA-256 `1a6434637b4a59c6f3aaf1da0f153c7e27a78618e3f957c44fdc5eda20c038b7`), removed the broker and temporary networks, then imported the HAR with ZAP under `--network=none`. The report identifies ZAP 2.17.1 and contains two normalized automated alerts: `OWERVA-ZAP-10038` (missing CSP header, medium) and `OWERVA-ZAP-10050` (retrieved from cache, informational). Both are **unverified scanner observations**; no exploitability claim follows. The one saved sanitized network-log evidence item has a matching SHA-256 (`c3999d24b7b908a9f01ef2e6953aef055f9948569bf15f1106fe72f22425799a`). The report did not contain the credential previously shared in chat. `cleanupCompleted` was true; no `ow_zap_` networks or `owerva-zap` containers remained.

This closes the bounded live passive ZAP validation. It does not validate active scanning, authenticated ZAP coverage, or optional testssl.sh TLS diagnostics. Those paths remain separate gates.

The remaining TLS gate is structural: `buildTestsslInvocationSpec` starts testssl in a container attached to a named network and passes a hostname to the scanner. `runTestsslAudit` checks the hostname's resolved addresses before launch, but the scanner later performs its own DNS lookup and opens raw TLS sockets. The existing HTTP egress broker cannot mediate those probes, so the preflight check alone does not establish pinned, approved egress for testssl. A live TLS run needs a separately contained raw TLS path that enforces destination and byte/time limits at the actual connection boundary, followed by a rootless Podman validation. Do not interpret the fixture-tested adapter as that proof.

The testssl 3.2 series supports an experimental `--proxy host:port` HTTP proxy path ([testssl documentation](https://testssl.sh/)). A possible implementation is a separate, TLS-only job-bound CONNECT broker instance, with an exact approved host:port, broker-owned DNS/IP pinning for each connection, connection and byte/time ceilings, and no external route in the testssl container. The existing browser egress broker explicitly destroys CONNECT sockets and should keep doing so; its HTTP-only contract must not be widened by the TLS integration. Proxy mode must be tested against the pinned image and report checks it cannot perform as `not-tested`; testssl documents that some diagnostics, including OCSP phone-out, do not work through its proxy path. Merely adding `--proxy` to the invocation without the contained CONNECT endpoint is insufficient.

The invocation builder now accepts an optional proxy only when its address follows the job-local `owerva-tls-broker-…:8444` form, and its focused ZAP/testssl adapter suite passes (8 tests). This prepares the scanner command but does not create that broker, prove the container network is internal, or validate any live TLS result. Until those gates pass, do not use proxy mode as evidence of contained TLS coverage.

A separate TLS-only CONNECT broker module and entrypoint now exist. They check the current job approval and exact HTTPS authority, reject mixed private DNS answers, dial a validated numeric address, and cap concurrent/total connections, bytes, idle time, and job duration. Two synthetic socket tests pass for allowed tunneling and rejected authority/private DNS. The scanner dispatcher still does not create a private network or start this service, and no pinned-image or live target probe has passed. This is implementation progress, not completed TLS containment.

The security worker can now forward a separately supplied job-local proxy address to `runTestsslAudit` and the invocation builder. This was typechecked with the adapter and worker builds. The dispatcher must supply that address only after creating a dedicated internal scanner network and TLS broker; the forwarding path itself is not a containment proof.

## 2026-12-06 contained TLS integration and limit

The previous `docker.io/drwetter/testssl.sh:3.2.0` image tag does not exist. The adapter now pins the official GHCR `3.2` image by digest `sha256:51918b1e954df0acee8c08d3ad5ce306710e4fefe49ed0e0f92728ecf9e7ff34`; its offline version output is **3.2.4**. The new `scan-tls-contained` command creates an internal Podman network for the scanner, starts a dedicated exact-target CONNECT broker on that network, and attaches only the broker to an external network. The adapter passes `--proxy`, `--ip=proxy`, and `--nodns=min` to the scanner. The CLI saves a sanitized report and removes the broker, scanner, scratch directory, and temporary networks.

The first run saved `artifacts/tls-contained-4b5c3f9fbc.json` with `scanProblem` because the scanner attempted local DNS on the internal network. A rerun with proxy DNS saved `artifacts/tls-contained-67bf31c3f6.json` but could not tunnel. A third run saved `artifacts/tls-contained-bdec1116b0.json`; its broker recorded TCP acceptance, CONNECT, and upstream connection. The only scanner entry was a warning that raw sockets did not work through this proxy. Its original parser classified that warning as a low-confidence site finding; the corrected parser classifies it as `not-tested` with zero findings. The local reclassification is saved in `artifacts/tls-contained-bdec1116b0-reclassified.json` with the original evidence hash. All original evidence hashes match their content. The scanner's reported `3.2.4` version contains trailing whitespace in its JSON; no target TLS posture is inferred from this run.

On a disposable internal Podman network, the pinned testssl image resolved and opened TCP to a disposable broker. Direct TCP attempts to public `1.1.1.1`, private `10.0.0.1`, and metadata `169.254.169.254` each exited 1. No scanner containers or temporary `ow_tls` networks remained after cleanup. This demonstrates the network boundary in this rootless Podman setup, but the optional testssl diagnostic still lacks useful target coverage. Its proxy raw-socket behavior needs a contained compatible execution path or explicit unsupported coverage before T31 TLS can be checked off.

The full workspace build passed after this integration. The combined T31/T32 focused suite passed 5 files and 26 tests. The original T31 TLS artifact is preserved as historical output; use the reclassified report for its corrected `not-tested` interpretation.

The TLS broker has since gained a raw ClientHello path on its private scanner listener. It validates the first TLS record, reloads the job approval, rechecks DNS/IP and budgets, and dials only the approved target's numeric address. Fixture sockets verify relay, rejection of unrelated raw bytes and mixed private DNS, and a concurrent lookup where only one approved connection may dial. The broker and CLI compile and the 13 focused T31 tests pass. A live Podman validation and useful TLS report are still required. An attempted offline Podman inspection was rejected by automatic approval review due to a usage limit; the action did not execute. The local bundle includes the new compiled module for the next image build.

Podman access later returned and the rebuilt-image owner-site run saved `artifacts/tls-contained-f7102683b2.json`. It exited 1 with one `not-tested` raw-socket limitation, zero findings, and a valid evidence hash. The broker logged a successful approved CONNECT/upstream connection but no raw ClientHello admission; the HTTP parse error therefore needs a safe packet-type classification before changing raw-relay handling. The temporary scanner containers and networks were removed. This retry does not establish useful target TLS coverage.

## T32 context

The owner supplied an admin login URL. Anonymous GET requests to `/admin`, `/admin/dashboard`, `/admin/products`, and `/admin/orders` each returned HTTP 307 to `/admin/login`; the login page returned HTTP 200. These are anonymous observations only. Authenticated role behavior and disposable writes remain unverified. A password posted in chat was not used or saved; the owner was asked to rotate it and prepare a disposable test credential outside chat.
