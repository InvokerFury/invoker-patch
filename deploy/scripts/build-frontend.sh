#!/usr/bin/env bash
# Build the Leptos WASM dashboard into dist/web.
# Requires: rustup target wasm32-unknown-unknown and wasm-bindgen-cli whose
# version matches the wasm-bindgen crate in Cargo.lock.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="${1:-$ROOT/dist/web}"
PROFILE="${PROFILE:-wasm-release}"

want=$(awk '/^name = "wasm-bindgen"$/{getline; gsub(/version = |"/,""); print; exit}' "$ROOT/Cargo.lock")
have=$(wasm-bindgen --version | awk '{print $2}')
if [[ "$want" != "$have" ]]; then
  echo "wasm-bindgen CLI $have does not match crate $want; install with: cargo install wasm-bindgen-cli --version $want" >&2
  exit 1
fi

cargo build --manifest-path "$ROOT/Cargo.toml" -p invoker-web --target wasm32-unknown-unknown --profile "$PROFILE"
rm -rf "$OUT"
mkdir -p "$OUT/pkg"
wasm-bindgen --target web --no-typescript --remove-name-section --out-name invoker_web --out-dir "$OUT/pkg" \
  "$ROOT/target/wasm32-unknown-unknown/$PROFILE/invoker-web.wasm"
cp "$ROOT/apps/web-frontend/static/"* "$OUT/"
# The API serves these copies to browsers that accept gzip.
find "$OUT" -type f \( -name '*.wasm' -o -name '*.js' -o -name '*.css' \) -exec gzip -9 -k -n {} +
echo "frontend built in $OUT"
