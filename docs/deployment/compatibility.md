# Container Runtime & Isolation Compatibility Matrix

This document records **actually tested** Podman runtime capabilities, limitations, and isolation paths for Owerva workers (`T30`).

## Tested Development Environment

- **Host OS:** Windows (`windows/amd64`) with WSL2
- **Podman Client:** `6.2.0` (`windows/amd64`)
- **Podman Server / Machine:** `podman-machine-default` (`wsl`, Fedora `45` `podman-machine-os`, Podman `6.2.1`, `8` CPUs, `2 GiB` RAM, `100 GiB` disk, `UserModeNetworking: true`)
- **Linux Kernel (WSL2):** `6.18.58.1-microsoft-standard-WSL2`
- **OCI Runtime:** `crun 1.31` (`cgroupVersion: v2`, `cgroupManager: systemd`)
- **Network Stack:** `netavark 2.1.0` + `aardvark-dns 2.1.0` + `pasta`
- **MAC / Seccomp:** `seccompEnabled: true` (`/usr/share/containers/seccomp.json`); `apparmorEnabled: false`; `selinuxEnabled: false`

## Observed Runtime Mode (`Rootless` Verified)

- After switching via `podman machine set --rootful=false`, `podman info` observed:
  - `security.rootless: true`
  - `remoteSocket.path: unix:///run/user/1000/podman/podman.sock`
  - `store.graphRoot: /home/user/.local/share/containers/storage`
  - `host.idMappings`: `uidmap` and `gidmap` active (`container_id 0 -> host_id 1000`, `1 -> 524288` size `1000000`)
  - `ociRuntime`: `crun 1.31` (`/run/user/1000/crun`), `cgroupVersion: v2`, `networkBackend: netavark 2.1.0`, `rootlessNetworkCmd: pasta`
- Note: Deeper/active scanning (`deeperScanningEnabled`) remains disabled by default. The temporary v1 staging owner approval is documented in `docs/security/p3-review-status.md`; worker containment remains a separate prerequisite.

## Observed Isolation & Policy Test Results

All probes below were executed directly against `podman-machine-default` using `docker.io/library/alpine:3.21`:

| Feature / Flag                            | Tested Command / Option                                          | Observed Result                                                                                  | Status           |
| ----------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | ---------------- |
| Non-root user execution                   | `--user=65532:65532`                                             | `uid=65532(65532) gid=65532(65532)`                                                              | Verified         |
| Capability drop                           | `--cap-drop=ALL`                                                 | `CapEff: 0000000000000000`                                                                       | Verified         |
| No privilege escalation                   | `--security-opt=no-new-privileges:true`                          | Enforced by `crun` with zero capabilities                                                        | Verified         |
| Read-only rootfs                          | `--read-only`                                                    | `touch /ro-fail` -> `Read-only file system`                                                      | Verified         |
| Bounded non-exec `/tmp`                   | `--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=4m`                    | Executing `/tmp/t.sh` -> `Permission denied`; writing `8 MiB` -> `No space left on device`       | Verified         |
| Network disabled (`source`)               | `--network=none`                                                 | `wget http://1.1.1.1` -> `Network unreachable`                                                   | Verified         |
| Internal isolated bridge                  | `podman network create --internal ow_test_internal` (`netavark`) | `wget http://1.1.1.1` -> `Network unreachable`                                                   | Verified         |
| PID ceiling (`cgroup v2`)                 | `--pids-limit=8`                                                 | Forking 10 children -> `sh: can't fork: Resource temporarily unavailable`                        | Verified         |
| CPU & memory limits                       | `--cpus=0.5 --memory=32m --memory-swap=32m`                      | Accepted and enforced by `systemd` / `crun` `cgroup v2`                                          | Verified         |
| Rootless daemon mode                      | `podman info` (`security.rootless`)                              | `security.rootless: true` with `uidmap`/`gidmap` (`1000`, `524288:1000000`)                        | Verified         |
| Docker Compose (`compose.isolation.yaml`) | Static reference topology                                        | Not executed directly via `podman-compose` in this session; `podman run` flags verified directly | Reference only   |

## Podman vs Docker Differences Recorded

1. **No Docker daemon socket:** Owerva workers never mount `/var/run/docker.sock` or `podman.sock`. `buildWorkerContainerSpec` in `packages/core/src/worker-contract.ts` generates argument arrays directly without shell interpolation.
2. **`netavark` `--internal` bridges:** Creating an isolated network via `podman network create --internal` blocks external routing at the `netavark` bridge without relying on Docker-only `iptables` assumptions.
3. **`podman machine ssh` on Windows:** Host-side SSH key ACLs may block `podman machine ssh`; standard `podman` CLI commands over the Windows named pipe (`\\.\pipe\podman-machine-default`) work without SSH.
4. **Hostile-code caveat:** Standard OCI containers share the Linux/WSL2 VM kernel (`6.18.58.1-microsoft-standard-WSL2`). If executing untrusted third-party build scripts or hostile code, use stronger isolation (gVisor `runsc`, Kata Containers, or Firecracker microVMs).
