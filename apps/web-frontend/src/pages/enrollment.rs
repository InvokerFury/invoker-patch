use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::ErrorBanner;
use crate::components::{EmptyState, error_box, loading_rows};
use crate::pages::short_time;
use crate::types::{CreatedEnrollmentToken, EnrollmentToken};

fn origin() -> String {
    web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .unwrap_or_else(|| "https://patch.example.com".into())
}

fn now_iso() -> String {
    String::from(js_sys::Date::new_0().to_iso_string())
}

#[component]
pub fn EnrollmentPage() -> impl IntoView {
    let reload = RwSignal::new(0u32);
    let err = RwSignal::new(None::<String>);
    let created = RwSignal::new(None::<CreatedEnrollmentToken>);
    let tokens = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<EnrollmentToken>>("/enrollment-tokens").await }
    });

    let name = RwSignal::new(String::new());
    let max_uses = RwSignal::new("1".to_owned());
    let hours = RwSignal::new("24".to_owned());
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let (Ok(uses), Ok(h)) = (
            max_uses.get().trim().parse::<i32>(),
            hours.get().trim().parse::<i64>(),
        ) else {
            err.set(Some("Uses and lifetime must be whole numbers.".into()));
            return;
        };
        let body = json!({ "name": name.get().trim(), "max_uses": uses, "expires_in_hours": h });
        spawn_local(async move {
            match api::post::<CreatedEnrollmentToken, _>("/enrollment-tokens", &body).await {
                Ok(t) => {
                    created.set(Some(t));
                    name.set(String::new());
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let revoke = move |id: String| {
        spawn_local(async move {
            match api::delete(&format!("/enrollment-tokens/{id}")).await {
                Ok(()) => reload.update(|n| *n += 1),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <h1>"Enroll hosts"</h1>
        <ErrorBanner err=err/>
        <section class="card">
            <h2>"New enrollment token"</h2>
            <form on:submit=submit class="form-row">
                <label>"Name" <input required maxlength="128" placeholder="web servers, rollout 1"
                    prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                <label>"Hosts allowed" <input type="number" min="1" max="10000" required
                    prop:value=move || max_uses.get() on:input=move |e| max_uses.set(event_target_value(&e))/></label>
                <label>"Valid for (hours)" <input type="number" min="1" max="720" required
                    prop:value=move || hours.get() on:input=move |e| hours.set(event_target_value(&e))/></label>
                <button type="submit">"Create token"</button>
            </form>
        </section>
        {move || created.get().map(|t| {
            let cmd = format!(
                "sudo INVOKER_ENROLL_TOKEN='{}' ./install-agent.sh \\\n    --binary ./invoker-agent \\\n    --server {} \\\n    --ca-fingerprint {}",
                t.secret, origin(), t.ca_fingerprint
            );
            view! {
                <section class="card notice" role="status">
                    <h2>"Token created: " {t.token.name.clone()}</h2>
                    <p><strong>"Copy it now. The secret is shown only once."</strong></p>
                    <p>"Secret: " <code class="secret">{t.secret.clone()}</code></p>
                    <p>"Agent CA fingerprint (SHA-256): " <code class="secret">{t.ca_fingerprint.clone()}</code></p>
                    <p>"Agents report to " <code>{t.agent_endpoint.clone()}</code></p>
                    <p>"On each host, from the agent release bundle:"</p>
                    <pre><code>{cmd}</code></pre>
                    <button class="ghost" on:click=move |_| created.set(None)>"Done, hide the secret"</button>
                </section>
            }
        })}
        <h2>"Tokens"</h2>
        <div class="table-card"><div class="table-scroll"><table>
            <thead><tr>
                <th scope="col">"Name"</th><th scope="col">"Used"</th><th scope="col">"Expires (UTC)"</th>
                <th scope="col">"Created (UTC)"</th><th scope="col">"State"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || tokens.get().map_or_else(|| loading_rows(6), |res| match res {
                    Err(e) => view! { <tr><td colspan="6">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(list) if list.is_empty() => view! { <tr><td colspan="6"><EmptyState icon="search" title="No tokens yet."/></td></tr> }.into_any(),
                    Ok(list) => list.into_iter().map(|t| {
                        // Both sides are UTC RFC 3339, so string order is time order.
                        let expired = t.expires_at.as_str() <= now_iso().as_str();
                        let state = if t.revoked_at.is_some() {
                            "revoked"
                        } else if t.uses >= t.max_uses {
                            "used up"
                        } else if expired {
                            "expired"
                        } else {
                            "active"
                        };
                        let usable = state == "active";
                        let id = t.id.clone();
                        view! {
                            <tr>
                                <td>{t.name.clone()}</td>
                                <td>{format!("{} / {}", t.uses, t.max_uses)}</td>
                                <td>{short_time(&t.expires_at)}</td>
                                <td>{short_time(&t.created_at)}</td>
                                <td><span class=if usable { "badge ok" } else { "badge" }>{state}</span></td>
                                <td>{usable.then(|| view! {
                                    <button class="ghost" on:click=move |_| revoke(id.clone())>"Revoke"</button>
                                })}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div></div>
    }
}
