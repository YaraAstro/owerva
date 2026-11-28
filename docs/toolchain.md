# Toolchain & Workspace Versions

## Runtime & Package Manager

- **Node.js**: `v22.20.0` (configured in `package.json` `engines.node` as `>=22.0.0 <23.0.0`)
- **pnpm**: `10.18.3` (configured in `package.json` `packageManager` as `pnpm@10.18.3`)

## Root `devDependencies` (exact pinned versions)

| Package             | Version   |
| ------------------- | --------- |
| `@eslint/js`        | `10.0.1`  |
| `@types/node`       | `26.6.11` |
| `eslint`            | `10.16.0` |
| `globals`           | `17.14.0` |
| `prettier`          | `3.10.1`  |
| `typescript`        | `6.0.3`   |
| `typescript-eslint` | `8.74.0`  |
| `vitest`            | `5.1.2`   |

## Workspace Conventions

- **TypeScript base config**: `tsconfig.base.json` (`target: ES2022`, `module: NodeNext`, `moduleResolution: NodeNext`, `strict: true`, `noUncheckedIndexedAccess: true`).
- **Package scaffolding**: `scripts/new-package.ps1` (Node/TypeScript packages only; do not rerun over existing packages).
- **Build & Typecheck**: Run dependency-ordered builds (`pnpm build`) before `pnpm typecheck` so dist-based imports resolve cleanly.
- **Lockfile**: `pnpm-lock.yaml` is committed. Fresh clones should run `pnpm install --frozen-lockfile`.

## License

Proposed project license: **Apache-2.0** (pending confirmation by the project owner).
