# ADR 0002: Network Containment & Egress Enforcement

- **Status:** Proposed (Pending Senior Review)
- **Date:** 2026-11-28
- **Decision Drivers:** Prevent SSRF, DNS rebinding, credential/metadata exfiltration, and unbounded crawl traffic during automated web auditing.

---

## Context

Owerva audits arbitrary web targets using HTTP clients, headless browsers (Playwright), and external scanners. Relying solely on URL regular expressions or Playwright `page.route()` interception is insufficient:

1. **TOCTOU / DNS Rebinding:** Validating a hostname once and letting the underlying HTTP client or browser re-resolve DNS allows an attacker-controlled DNS server to return a public IP on check and `127.0.0.1` or `169.254.169.254` on connect.
2. **Alternate IP Forms & IPv6:** Decimal, hex, octal, IPv4-mapped IPv6 (`::ffff:127.0.0.1`), NAT64 (`64:ff9b::/96`), ULA (`fc00::/7`), and link-local (`fe80::/10`) addresses bypass naive string checks.
3. **Browser Subresource & Side Channels:** Headless browsers can initiate fetches, WebSockets, WebRTC ICE/STUN, DNS prefetch, service workers, and redirects outside simple route handlers.

---

## Decision

### 1. Isolated Non-Root Worker
- Audit execution (browsers, HTTP fetchers, external scanners) runs inside an isolated, unprivileged non-root worker container/sandbox with read-only root filesystem where possible and ephemeral `/tmp`.
- Fixture servers (`fixtures/web/`) are excluded from production worker images.

### 2. Connection-Boundary Egress Enforcement
- **Single-Resolve, Pinned-IP Transport:** `@owerva/scope` (`packages/scope/src/transport.ts`) resolves DNS once, validates **all** returned A/AAAA records against the mode's IP classification policy, and pins the socket connection directly to the validated IP via custom `lookup` binding.
- **Address Policy:**
  - `fixture` mode: only explicitly allowlisted loopback origins (`127.0.0.1`, `localhost`, `::1`) are permitted. Fixture mode is never a global override.
  - Non-fixture modes (`local`, `staging`, `production`): strictly deny loopback, RFC 1918 private, CGNAT (`100.64.0.0/10`), link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`), multicast, ULA (`fc00::/7`), tunneling prefixes (6to4/Teredo), and reserved ranges.
- **Network Namespace / Egress Firewall:** Beyond application-level transport pinning, the worker network namespace must block egress to host-local networks, cloud metadata endpoints (`169.254.169.254`, `fd00:ec2::254`), internal management services, and credential stores at the OS/firewall boundary.

### 3. No Host Credentials or Secret Injection
- Workers have no access to host environment secrets, cloud IAM roles, or signing keys.
- Config snapshots exclude credentials.

### 4. Redirect & Budget Policy
- Automatic redirect following is disabled (`redirect: 'manual'`).
- Every redirect hop (`301`, `302`, `303`, `307`, `308`) is resolved relative to the current URL, re-validated against `url.ts`, `policy.ts`, `budget.ts`, and DNS/IP policy, and capped at `maxRedirects` (default `5`).
- Redirects, retries, and subresources are counted atomically against `maxRequests`, `maxBytes`, and `maxDurationMs`.

### 5. Browser Subresource Channels
- Playwright `page.route()` is used only as a **secondary** defense and telemetry hook.
- Primary containment for browser subresources (XHR, fetch, images, stylesheets, fonts, scripts, WebSockets) is enforced via an isolated egress proxy / network namespace that applies the same connection-boundary IP/origin/budget rules, with WebRTC and DNS-over-HTTPS disabled.

### 6. Process and Memory Ceilings
- Worker processes are bounded by cgroup CPU, memory, PID, and wall-clock (`maxDurationMs`) limits; hard budget exhaustion aborts the `AbortController` and terminates the worker cleanly.

---

## Rollout Gate

- **Public mode remains disabled (`allowNonFixtureModes: false` default) until:**
  1. Senior security review of this ADR and `@owerva/scope` is complete.
  2. Container/network-namespace egress enforcement and browser proxy containment are verified in CI.
