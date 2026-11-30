# P3 Security Review & Enablement Gate (T30–T33)

**Current Posture:** `DEEPER_SCANNING_DISABLED` (fail-closed). The CLI's separate `scan-hosted` command permits only a bounded, unauthenticated HTTPS `HEAD` check of an explicitly named public origin; it does not invoke the browser or external scanners.

## Mandatory Independent Review Gate

Per the P3 security specification, high-impact features remain **disabled by default** until an independent senior security reviewer provides written approval covering:

1. `ApprovalRecord` enforcement, immutable per-job `ApprovalSnapshot`, and live expiry/revocation checks (`packages/schema/src/approval.ts`, `packages/scope/src/approval.ts`).
2. Secret boundary controls, short-lived credential leases, absence of payload/CLI/log secrets, and accidental-leak quarantine + automatic credential revocation (`packages/core/src/secrets.ts`, `packages/evidence/src/store.ts`).
3. Worker containment boundaries (`workers/browser`, `workers/security`, `workers/source`, `packages/core/src/worker-contract.ts`, `infrastructure/docker/*`), including browser and external scanner egress enforcement.
4. Podman runtime verification (`docs/deployment/compatibility.md`), including switching `podman-machine-default` or production Linux hosts to verified rootless mode (`security.rootless: true`).

## Sign-off Status

| Gate Item                            | Automated Lab Tests                                                                                                                       | Independent Reviewer Sign-off |
| ------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------- |
| T30 ApprovalRecord & Snapshot        | Implemented & tested                                                                                                                      | `PENDING_INDEPENDENT_REVIEW`  |
| T30 Secret Boundaries & Quarantine   | Implemented & tested                                                                                                                      | `PENDING_INDEPENDENT_REVIEW`  |
| T30 Worker Contract & Containment    | Implemented & tested                                                                                                                      | `PENDING_INDEPENDENT_REVIEW`  |
| T30 Rootless Podman Verification     | Rootless `podman-machine-default` (`rootless: true`) verified                                                                             | `PENDING_INDEPENDENT_REVIEW`  |
| T31 ZAP & `testssl.sh` Integration   | Passive fixture-only adapter & worker verified (`docs/security/zap-integration.md`)                                                       | `PENDING_INDEPENDENT_REVIEW`  |
| T32 Role, Tenant & Workflow Rules    | Synthetic `fixtures/auth-app` & `authorization.ts` verified; ELANDRO/POBEMA staging gated (`docs/security/asvs-access-control-review.md`) | `PENDING_INDEPENDENT_REVIEW`  |
| T31–T33 Active / Full External Modes | Disabled by default (`deeperScanningEnabled: false`, `allowNonFixtureModes: false`); the narrow `scan-hosted` header check is separate    | `PENDING_INDEPENDENT_REVIEW`  |
