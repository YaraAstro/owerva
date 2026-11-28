# OWERVA

OWERVA monorepo workspace.

## Workspace Structure

- `apps/` — applications
- `packages/` — shared packages (including `packages/schema` as `@owerva/schema`)
- `packages/auditors/` — auditor packages
- `packages/adapters/` — adapter packages
- `workers/` — background workers
- `integrations/` — external integrations
- `fixtures/` — test fixtures
- `scripts/` — workspace scripts (e.g., `new-package.ps1`)
- `docs/` — documentation and Architecture Decision Records (`docs/adr/`)
- `tests/` — root workspace tests

## Getting Started

```powershell
pnpm install --frozen-lockfile
pnpm build
pnpm typecheck
pnpm test
pnpm lint
pnpm format:check
```

See [docs/toolchain.md](docs/toolchain.md) for exact Node, pnpm, and dependency versions.

## License

Proposed license: **Apache-2.0** (pending confirmation by the project owner).
