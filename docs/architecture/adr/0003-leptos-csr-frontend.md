# ADR-0003: Leptos client-side rendered frontend served by the API server

Status: Accepted (2026-12-20)

## Context
The frontend must be Rust. Leptos supports SSR and CSR. SSR couples the
frontend build to the server binary through `cargo-leptos`.

## Decision
Start with a Leptos CSR application built to static WASM assets by
`deploy/scripts/build-frontend.sh` (cargo and `wasm-bindgen`).
`api-server` serves the assets and the JSON API from the same origin, so
cookies stay `SameSite=Strict` and no CORS is needed. SSR can be adopted later
for specific pages without changing the API.

## Consequences
Simpler build and security model. First paint requires WASM download.
