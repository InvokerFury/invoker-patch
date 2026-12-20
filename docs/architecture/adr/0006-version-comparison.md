# ADR-0006: Native RPM and dpkg version comparison

Status: Accepted (2026-12-20)

## Decision
Implement `rpmvercmp` (EVR, including `~` and `^`) and dpkg
`verrevcmp` semantics in Rust in `crates/package-inventory`, verified against
test vectors from both package managers' documented behaviour. String or
semver comparison is never used for package versions.
