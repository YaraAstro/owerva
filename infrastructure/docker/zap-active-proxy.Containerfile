FROM docker.io/library/node:22.20.0-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production OWERA_ACTIVE_PROXY_REGISTRATION_FILE=/run/owerva/active-proxy-registration.json OWERA_ACTIVE_PROXY_TOKEN_FILE=/run/owerva/token OWERA_ACTIVE_PROXY_CERT_FILE=/run/owerva/active-proxy.crt OWERA_ACTIVE_PROXY_KEY_FILE=/run/owerva/active-proxy.key
COPY infrastructure/docker/bundles/egress-broker ./
USER 65532:65532
ENTRYPOINT ["node", "/app/dist/active-proxy-main.js"]
