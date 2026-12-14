# T32: Access Control, Tenant & Workflow Verification (OWASP ASVS Review)

This document maps OWERVA's T32 authorization verification module (`packages/auditors/security/src/authorization.ts`) and isolated synthetic fixtures (`fixtures/auth-app`) to [OWASP ASVS](https://asvs.owasp.org/) access control and session expiry verification requirements. Independent senior review remains pending. A valid temporary v1 owner approval can authorize narrowly scoped staging checks under the documented exception; it does not count as reviewer sign-off.

## 1. Scope & Non-Exploratory Principles

- **Explicit expectation matrices only:** Verification uses approved test identity references (`accountRef` + `credentialRef`) and explicitly declared expected outcomes. Credential guessing, password spraying, ID brute-forcing, and unapproved exploratory crawling are forbidden.
- **Read-only by default:** Anonymous access, role access, same-tenant object ownership, cross-tenant boundaries, and session expiry assertions execute read-only first (`includeWrites: false`).
- **Gated synthetic writes with mandatory cleanup:** Mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) require `includeWrites: true`, `deeperScanningEnabled: true`, `ApprovalRecord` approval for `authenticated-write`, `synthetic: true` payload marking, and deterministic `finally`-block cleanup verified absent (`404`/`410`).
- **Unknown policy classification:** Rules marked `policyStatus: "unknown"` are classified as `manual-review` (`OWERVA-SEC-AUTHZ-MANUAL-REVIEW`), never reported as verified vulnerabilities.

## 2. OWASP ASVS Access Control Mapping

| Category              | OWASP ASVS Section | OWERVA Rule Prefix                | Fixture & Scenario Verification                                                                                                   |
| --------------------- | ------------------ | --------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `anonymous-access`    | V4.1.1 / V4.1.5    | `OWERVA-SEC-AUTHZ-ANONYMOUS`      | Public gallery allowed (`200`); `/api/me`, `/api/stores/*/orders`, protected files denied (`401`).                                |
| `role-access`         | V4.1.2 / V4.2.1    | `OWERVA-SEC-AUTHZ-ROLE`           | Ordinary user / store staff denied admin/curator/settlement endpoints (`403`); admin allowed (`200`).                             |
| `ownership`           | V4.2.2             | `OWERVA-SEC-AUTHZ-OWNERSHIP`      | Same-tenant peer order/enquiry access denied (`403`, anti-IDOR); own record allowed (`200`).                                      |
| `tenant-boundary`     | V4.1.3 / V4.2.2    | `OWERVA-SEC-AUTHZ-TENANT`         | Alpha user/North staff denied Beta/South store orders and private/protected files (`403`).                                        |
| `session-expiry`      | V3.3.1 / V3.3.2    | `OWERVA-SEC-AUTHZ-SESSION-EXPIRY` | Expired session token rejected (`401`) on authenticated endpoints.                                                                |
| `workflow-transition` | V4.2.1 / V4.3.2    | `OWERVA-SEC-AUTHZ-WORKFLOW`       | Ordinary user / staff blocked from admin-only `approved` transition (`403`); synthetic create + cleanup leaves zero test records. |

## 3. ELANDRO & POBEMA Staging Scenarios

- **ELANDRO (`elandro-staging`):** Models public gallery browsing (paired with T21 `ELANDRO_GALLERY_ENQUIRY_JOURNEY`), enquiry ownership, curator role boundaries, session expiry, synthetic enquiry cleanup, and unknown embargo preview policy (`manual-review`).
- **POBEMA (`pobema-staging`):** Models multi-store tenant boundaries (`pobema-store-north`, `pobema-store-south`), customer/staff/manager/admin role hierarchy, protected specification files, order approval workflow, synthetic order cleanup, and unknown cross-store shared draft policy (`manual-review`).
- **Fail-closed real-application guard:** Both scenarios set `requiresOwnerApproval: true` and `requiresStagingFixturesAndOwnerCredentials: true`. Execution refuses (`not-tested`) unless `ScopePolicy` allows staging (`allowNonFixtureModes: true`), a valid `ApprovalSnapshot` with independent reviewer approval or a valid temporary v1 owner approval for staging and external egress is supplied, and `stagingFixturesReady` + `ownerCredentialsSupplied` are confirmed. See [the v1 owner approval policy](./p3-review-status.md#temporary-v1-owner-approval).

## 4. Independent Review Checklist (2–3 h)

- [ ] Verify `fixtures/auth-app/expected-access.json` and `fixtures/auth-app/server.mjs` remain strictly isolated from real data and credentials.
- [ ] Review OWASP ASVS V4.1–V4.3 and V3.3 mappings against ELANDRO and POBEMA staging expectation matrices.
- [ ] Confirm `ApprovalRecord` / `ApprovalSnapshot`, `WorkerSecretBroker` origin-bound leases, and `EvidenceStore` sanitization prevent any test credential or token leakage in `network-log` artifacts or findings.
- [ ] Confirm synthetic write cleanup runs unconditionally and leaves zero records (`404`/`410` absence check).
- [ ] Record independent sign-off in `docs/security/p3-review-status.md` before v2 production or external scanning. For v1 staging, follow the temporary owner approval gate in that document while leaving independent sign-off pending.
