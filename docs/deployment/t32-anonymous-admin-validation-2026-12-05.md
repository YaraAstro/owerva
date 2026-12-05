# T32 anonymous admin validation, 2026-12-05

## Scope

The site owner authorized passive checks of `https://elandrofurntiture.netlify.app/` in chat, under `CHAT-2026-12-02-ELANDRO-PASSIVE`. A short-lived local approval limited this run to GET, one page, 100 requests, 10 MB, and 120 seconds. The selected route was `/admin`; the run used the rootless Podman browser worker and egress broker. No login or write was attempted.

## Result

The contained run saved `artifacts/run-2026-12-05T09-02-26-516Z-d609d1b5` and a CLI report at `artifacts/t32-anon-admin-repeat-report.json`. Its manifest is completed; all three evidence files exist and match their recorded SHA-256 hashes. The requested `/admin` route ended at `/admin/login` with HTTP 200 and an observed load event. Navigation and compatibility navigation parity passed. There were no page exceptions and no findings.

Eight page resources were blocked by scan scope or transport policy. Chromium reported eight corresponding `ERR_BLOCKED_BY_CLIENT.Inspector` console messages. The browser now records the blocked requests and labels scanner-origin console errors; the compatibility rule excludes those messages from site failures and reports console coverage as `not-tested`. The CLI returned exit 3 for incomplete coverage. This does not establish that the site has no console errors when all resources are available. The web-features rule was also `not-tested` because no feature IDs and target-browser policy were supplied.

Earlier anonymous direct GET checks of `/admin`, `/admin/dashboard`, `/admin/products`, and `/admin/orders` returned HTTP 307 to `/admin/login`. Those responses and this rendered page establish only anonymous routing behavior.

## Remaining T32 validation

The owner reported one admin role. Authenticated checks need a rotated disposable credential supplied outside chat, verified post-login route expectations, and a read-only scenario. Any synthetic write needs separate scope and cleanup approval. The password previously posted in chat was not used or stored in an approval record.
