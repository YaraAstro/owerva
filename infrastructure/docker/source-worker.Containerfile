# Pinned base image matching docs/toolchain.md (Node.js 22.20.0)
FROM docker.io/library/node:22.20.0-bookworm-slim

ENV NODE_ENV=production \
    OWERA_WORKER_TYPE=source

RUN groupadd --gid 65532 owerva \
    && useradd --uid 65532 --gid 65532 --create-home --shell /usr/sbin/nologin owerva \
    && mkdir -p /app /scratch /workspace \
    && chown -R 65532:65532 /app /scratch /workspace

WORKDIR /app

COPY --chown=65532:65532 packages/schema/dist ./packages/schema/dist
COPY --chown=65532:65532 packages/scope/dist ./packages/scope/dist
COPY --chown=65532:65532 packages/evidence/dist ./packages/evidence/dist
COPY --chown=65532:65532 packages/core/dist ./packages/core/dist
COPY --chown=65532:65532 workers/source/dist ./workers/source/dist

USER 65532:65532

ENTRYPOINT ["node", "/app/workers/source/dist/index.js"]
