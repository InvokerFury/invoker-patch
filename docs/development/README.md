# Development guide

- Toolchain is pinned in `rust-toolchain.toml` (includes the wasm32 target).
- Integration tests use `#[sqlx::test]`, which creates and drops a database per
  test. Set `DATABASE_URL` to a role allowed to `CREATE DATABASE`.
- The frontend is excluded from `default-members`; build it with
  `deploy/scripts/build-frontend.sh` or check it with
  `cargo check -p invoker-web --target wasm32-unknown-unknown`.
- Leptos `view!` macro: wrap comparisons in braces inside attributes
  (`disabled=move || { a >= b }`), otherwise `>` ends the tag.
- Add a permission: extend `permissions!` in `crates/rbac`, add a migration
  inserting the code, and assign it to built-in roles in both places.
