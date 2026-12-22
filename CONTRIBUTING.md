# Contributing

## Branches

- `main`: releases only, updated from `release/*` via pull request. Never push directly.
- `develop`: integration branch (default).
- `feature/*`, `fix/*`, `security/*`, `release/*`: short-lived branches into `develop`.

Never force-push shared branches or rewrite published history.

## Commits

[Conventional Commits](https://www.conventionalcommits.org/): `feat(auth): ...`,
`fix(api): ...`, `docs: ...`, `ci: ...`, `chore: ...`, `test: ...`, `security: ...`.

## Before pushing

```bash
cargo fmt --all
cargo clippy --workspace --exclude invoker-web --all-targets -- -D warnings
cargo clippy -p invoker-web --target wasm32-unknown-unknown -- -D warnings
DATABASE_URL=postgres://localhost/invoker_dev cargo test --workspace --exclude invoker-web
```

## Rules

- No secrets, certificates or tokens in the repository. `.env` files are ignored.
- All SQL uses bind parameters. Dynamic SQL may only concatenate compile-time constants
  and must be wrapped in `AssertSqlSafe` with a comment.
- New permissions are added to `crates/rbac` **and** a migration; a test checks they match.
- Every security-relevant action writes an audit record in the same transaction.
- Never disable a test or security check to make CI pass.

## Pull requests

Describe: implementation, security implications, database changes, test results,
deployment implications and known limitations.
