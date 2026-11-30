# Pinned Playwright runtime matching packages/browser/package.json (1.65.1)
FROM mcr.microsoft.com/playwright:v1.65.1-noble

ENV NODE_ENV=production \
    OWERA_WORKER_TYPE=browser \
    OWERA_CHROMIUM_SANDBOX=1

RUN mkdir -p /app /scratch \
    && chown -R pwuser:pwuser /app /scratch

WORKDIR /app

COPY --chown=pwuser:pwuser packages/schema/dist ./packages/schema/dist
COPY --chown=pwuser:pwuser packages/scope/dist ./packages/scope/dist
COPY --chown=pwuser:pwuser packages/browser/dist ./packages/browser/dist
COPY --chown=pwuser:pwuser packages/core/dist ./packages/core/dist
COPY --chown=pwuser:pwuser workers/browser/dist ./workers/browser/dist

# Non-root execution preserves Chromium sandbox without host socket or host network
USER pwuser

ENTRYPOINT ["node", "/app/workers/browser/dist/index.js"]
