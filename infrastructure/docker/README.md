# Owerva Worker Containers & Isolation Infrastructure

This directory contains pinned OCI Containerfiles and reference network-separation topology for Owerva workers:

- `worker-base.Containerfile` — Pinned `node:22.20.0-bookworm-slim` non-root baseline (`65532:65532`).
- `browser-worker.Containerfile` — Pinned Playwright runtime (`v1.65.1-noble`) with non-root `pwuser` and Chromium sandbox enabled.
- `security-worker.Containerfile` — Pinned non-root security worker (`OWERA_DEEPER_SCANNING_ENABLED=0` by default).
- `source-worker.Containerfile` — Pinned non-root source inspection worker designed for `--network=none` and read-only snapshot mounts.
- `compose.isolation.yaml` — Reference two-network topology (`mgmt_net` vs `untrusted_exec_net`).

## Containment Rules

1. **No host socket or host network:** Workers never mount `/var/run/docker.sock` or `podman.sock`, and never run with `--network=host`.
2. **Network separation:** Management DB/queue services belong strictly on `mgmt_net`; workers run on `untrusted_exec_net` (or `--network=none` for `source-worker`) and communicate only via a narrow reviewed broker.
3. **Egress enforcement:** Outbound HTTP/browser requests pass through `@owerva/scope` DNS/IP revalidation (`constrainedFetch` / egress proxy) so private, loopback, CGNAT, and cloud metadata IPs remain blocked.
4. **Read-only rootfs & bounded scratch:** Workers run with `--read-only`, dropped Linux capabilities (`--cap-drop=ALL`), `no-new-privileges`, and bounded per-job scratch storage.
5. **Stronger isolation notice:** Standard Linux containers share the host/VM kernel and are **not** a sufficient hostile-code sandbox on their own. If the threat model includes executing untrusted code or hostile repositories, use gVisor (`runsc`), Kata Containers, or microVM isolation (e.g., Firecracker).
