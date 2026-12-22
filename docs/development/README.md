# Development guide

- Toolchain is pinned in `rust-toolchain.toml` (includes the wasm32 target).
- Integration tests use `#[sqlx::test]`, which creates and drops a database per
  test. Set `DATABASE_URL` to a role allowed to `CREATE DATABASE`.
- The frontend is excluded from `default-members`; build it with
  `deploy/scripts/build-frontend.sh` or check it with
  `cargo check -p invoker-web --target wasm32-unknown-unknown`.
- The design system, shared components and page rules are in
  [ui-redesign.md](ui-redesign.md).
- Leptos `view!` macro: wrap comparisons in braces inside attributes
  (`disabled=move || { a >= b }`), otherwise `>` ends the tag.
- Add a permission: extend `permissions!` in `crates/rbac`, add a migration
  inserting the code, and assign it to built-in roles in both places.

## Package version comparison

`crates/package-inventory` implements `rpmvercmp`/EVR and dpkg `verrevcmp`.
Besides the unit vectors (including rpm's upstream `rpmvercmp.at` cases), the
implementations were cross-checked on 2026-12-20 against the real tools:
5,000 random EVR pairs against librpm 4.18 `labelCompare` and 3,000 random
pairs against `dpkg --compare-versions`, with zero mismatches.
