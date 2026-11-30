# Pinned base image matching docs/toolchain.md (Node.js 22.20.0)
FROM docker.io/library/node:22.20.0-bookworm-slim

ENV NODE_ENV=production \
    OWERA_WORKER_CONTAINMENT=1

RUN groupadd --gid 65532 owerva \
    && useradd --uid 65532 --gid 65532 --create-home --shell /usr/sbin/nologin owerva \
    && mkdir -p /app /scratch \
    && chown -R 65532:65532 /app /scratch

WORKDIR /app

# Worker images must never ship fixture servers, host credentials, or container sockets.
COPY --chown=65532:65532 package.json pnpm-workspace.yaml ./
COPY --chown=65532:65532 packages/schema/package.json packages/schema/dist ./packages/schema/
COPY --chown=65532:65532 packages/scope/package.json packages/scope/dist ./packages/scope/
COPY --chown=65532:65532 packages/evidence/package.json packages/evidence/dist ./packages/evidence/
COPY --chown=65532:65532 packages/core/package.json packages/core/dist ./packages/core/

USER 65532:65532
