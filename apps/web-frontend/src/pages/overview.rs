use leptos::prelude::*;

use crate::api;
use crate::app::use_session;
use crate::pages::hosts::FleetTiles;
use crate::pages::intel::IntelTiles;
use crate::pages::vulns::VulnTiles;

#[component]
pub fn OverviewPage() -> impl IntoView {
    let session = use_session();
    let health = LocalResource::new(|| async { api::health().await });
    let me = move || session.0.get();

    view! {
        <h1>"Overview"</h1>
        <Show when=move || session.can("hosts.read")>
            <h2>"Fleet"</h2>
            <FleetTiles/>
        </Show>
        <Show when=move || session.can("vulnerabilities.read")>
            <h2>"Vulnerabilities on the fleet"</h2>
            <VulnTiles/>
        </Show>
        <Show when=move || session.can("cves.read")>
            <h2>"Vulnerability intelligence"</h2>
            <IntelTiles/>
        </Show>
        <div class="grid">
            <section class="card">
                <h2>"Platform"</h2>
                {move || match health.get() {
                    None => view! { <p class="muted">"Checking…"</p> }.into_any(),
                    Some(Ok(h)) => view! {
                        <p><span class="badge ok">{h.status}</span>" API version "{h.version}</p>
                    }.into_any(),
                    Some(Err(e)) => view! { <p><span class="badge bad">"unavailable"</span>" "{e.message}</p> }.into_any(),
                }}
            </section>
            <section class="card">
                <h2>"Your access"</h2>
                {move || me().map(|m| view! {
                    <p>"Roles: " <strong>{m.roles.join(", ")}</strong></p>
                    <p class="muted">{m.permissions.len()}" permissions granted"</p>
                })}
            </section>
        </div>
        <section class="card">
            <h2>"Roadmap status"</h2>
            <p class="muted">
                "This build provides authentication, role-based access control, the audit trail, agent "
                "enrollment, package inventory, update detection, CVE intelligence (CISA KEV, EPSS, NVD "
                "and distribution advisories) and distribution-aware vulnerability assessment with an "
                "explainable risk score. Patch execution arrives in a later sprint."
            </p>
        </section>
    }
}
