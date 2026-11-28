# Security Policy

## Handling Credentials and Artifacts

- Never commit real credentials, API keys, tokens, `.env` files, or raw scan artifacts to the repository.
- Use `.env.example` for documenting required environment variables without secret values.
- Local test credentials, SQLite databases (`*.sqlite*`), and `artifacts/` are excluded via `.gitignore`.

## Dependency Security

- Commit `pnpm-lock.yaml` and use `pnpm install --frozen-lockfile` on fresh clones.
- If dependency install scripts are blocked by pnpm, inspect the package and approve only required trusted build scripts; do not disable build-script protection globally.

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to the repository maintainers rather than opening a public issue.
