# Releases and artifact verification

## How a release is made

1. Cut `release/X.Y.Z` from `develop`, set the workspace version to `X.Y.Z`,
   update `CHANGELOG.md`, and let CI pass on the branch.
2. Merge the release branch into `main` through a pull request (never push to
   `main` directly), then tag the merge commit `vX.Y.Z`.
3. The tag starts `.github/workflows/release.yml`. It checks that the tag
   matches the workspace version, builds the artifacts, signs them and opens a
   **draft** GitHub release. A maintainer reviews the draft and publishes it.
   The workflow does not deploy anything.

## What a release contains

| Asset | Content |
|---|---|
| `invoker-server-X.Y.Z-x86_64-linux-gnu.tar.gz` | `invoker-api`, `invoker-worker` (glibc 2.34 or newer) |
| `invoker-web-X.Y.Z.tar.gz` | Built dashboard (for `server.frontend_dir`) |
| `invoker-agent-X.Y.Z-x86_64-linux-musl` | Static Linux agent for x86_64 hosts |
| `invoker-agent-X.Y.Z-aarch64-linux-musl` | Static Linux agent for 64-bit ARM hosts (from 0.2.0) |
| `invoker-deploy-X.Y.Z.tar.gz` | systemd units, Compose files, monitoring and nginx examples, scripts, example config |
| `invoker-sbom-X.Y.Z.cdx.tar.gz` | CycloneDX SBOM for every crate |
| `SHA256SUMS` | Checksums of all of the above |
| `*.sigstore.json` | Sigstore bundle (signature and certificate) for each file |

The container image `ghcr.io/<owner>/invoker-patch:vX.Y.Z` is signed with
cosign by digest and carries SLSA provenance and an SBOM attestation. All
signatures are keyless: they are bound to this repository's release workflow
through GitHub's OIDC identity, so there is no signing key to leak or rotate.

## Verifying before you install

```sh
v=X.Y.Z
sha256sum --check --ignore-missing SHA256SUMS

# Signature: must come from this repository's release workflow on the tag.
cosign verify-blob \
  --bundle invoker-agent-$v-x86_64-linux-musl.sigstore.json \
  --certificate-identity "https://github.com/<owner>/invoker-patch/.github/workflows/release.yml@refs/tags/v$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  invoker-agent-$v-x86_64-linux-musl

# Build provenance (needs the GitHub CLI).
gh attestation verify invoker-agent-$v-x86_64-linux-musl --repo <owner>/invoker-patch

# Container image.
cosign verify ghcr.io/<owner>/invoker-patch:v$v \
  --certificate-identity "https://github.com/<owner>/invoker-patch/.github/workflows/release.yml@refs/tags/v$v" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Do not install an artifact whose checksum or signature does not verify.

## Not covered yet

- The signed agent binary of a release is not yet a self-update release:
  sign it with your offline release key first
  ([agent updates](../operations/agent-updates.md)).
- Server and worker binaries for aarch64. The install test builds and runs
  them on ARM, but releases contain x86_64 builds only, and so does the
  container image.
