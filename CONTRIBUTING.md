# Contributing to OWERVA

## Prerequisites

- Node.js (see `engines.node` in `package.json` and [docs/toolchain.md](docs/toolchain.md))
- pnpm (see `packageManager` in `package.json` and [docs/toolchain.md](docs/toolchain.md))

## Setup

```powershell
pnpm install --frozen-lockfile
```

## Creating a New Node Package

Use `scripts/new-package.ps1` for standard Node/TypeScript packages (do not use for Next.js or non-Node tools, and do not rerun over an existing package):

```powershell
.\scripts\new-package.ps1 packages/<name> '@owerva/<name>'
```

Keep imports pointing to built package exports (`dist/`), not sibling `src/` directories. Run dependency-ordered builds (`pnpm build`) before typechecking packages with dist-based imports.

## Verification

Before committing, run:

```powershell
pnpm build
pnpm typecheck
pnpm test
pnpm lint
pnpm format:check
```

Do not commit real credentials, `.env` files, or raw scan artifacts.

## License

Proposed license: **Apache-2.0** (pending confirmation by the project owner). Contributions are expected to be compatible with Apache-2.0.
