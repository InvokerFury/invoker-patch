# Invoker Patch

Linux patch management and vulnerability platform in Rust: Axum API, worker,
Leptos dashboard, PostgreSQL and a Linux agent. The layout is in `README.md`.

## Read before you change

| Change | Read |
|---|---|
| Behaviour or a new feature | `docs/PRODUCT.md` |
| Dashboard | `docs/development/ui-redesign.md` |
| Login, permissions, agent protocol, secrets, anything exposed | `docs/security/threat-model.md` |
| Patch jobs | `docs/operations/patching.md` |

Update these files in the same pull request when a change makes them wrong. A
new threat or control goes into the threat model with the test that proves it.

## Rules

- `CONTRIBUTING.md` holds the branch, commit and code rules and the checks to
  run before pushing.
- Pull requests go to `develop`. Never push to `main`, never force-push a
  shared branch.
- Never add a way to run a free-form command on a host.
- Never copy code or assets from PatchMon (AGPL-3.0).

## Working here

- Finish with the `verify` skill when a change affects the running product:
  start it, use it in the browser, try to break it, and say what you could not
  check.
- Then review your own diff with `/code-review` before opening the pull request.
- Tests need `DATABASE_URL` for a role that may create databases.
- For speed work, name the action and the limit, measure before and after the
  same way, and record the result in `docs/operations/capacity.md`.
