use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::ErrorBanner;
use crate::components::{
    ConfirmDialog, DataTable, Icon, PageHeader, ago, badge, capital, table_rows, use_toasts,
};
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
    let toasts = use_toasts();
    let revoking = RwSignal::new(false);
    let doomed = RwSignal::new((String::new(), String::new()));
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
                Ok(()) => {
                    toasts.ok("Token revoked.");
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };

    view! {
        <PageHeader title="Enroll hosts" subtitle="Create a token, then run the installer on each Linux host. The agent reports its packages within a minute."/>
        <ErrorBanner err=err/>
        <div class="grid">
            <section class="card">
                <div class="card-head"><h2><Icon name="plus-server"/>"New enrollment token"</h2></div>
                <form on:submit=submit class="form-grid">
                    <label>"Name"<input required maxlength="128" placeholder="Web servers, rollout 1"
                        prop:value=move || name.get() on:input=move |e| name.set(event_target_value(&e))/></label>
                    <label>"Hosts allowed"<input type="number" min="1" max="10000" required
                        prop:value=move || max_uses.get() on:input=move |e| max_uses.set(event_target_value(&e))/></label>
                    <label>"Valid for (hours)"<input type="number" min="1" max="720" required
                        prop:value=move || hours.get() on:input=move |e| hours.set(event_target_value(&e))/></label>
                    <div><button type="submit">"Create token"</button></div>
                </form>
            </section>
            <section class="card">
                <div class="card-head"><h2>"How it works"</h2></div>
                <ol class="timeline">
                    <li><strong>"Create a token"</strong><span class="muted">"It limits how many hosts may join and for how long. The secret is shown once."</span></li>
                    <li><strong>"Install the agent"</strong><span class="muted">"Run the command shown here on each host, from the agent release bundle."</span></li>
                    <li><strong>"The host appears"</strong><span class="muted">"Each host gets its own certificate, so it can be revoked on its own."</span></li>
                </ol>
                <a class="button" href="/hosts">"View hosts"</a>
            </section>
        </div>
        {move || created.get().map(|t| {
            let cmd = format!(
                "sudo INVOKER_ENROLL_TOKEN='{}' ./install-agent.sh \\\n    --binary ./invoker-agent \\\n    --server {} \\\n    --ca-fingerprint {}",
                t.secret, origin(), t.ca_fingerprint
            );
            view! {
                <section class="card notice" role="status">
                    <h2>"Token created: "{t.token.name.clone()}</h2>
                    <p><strong>"Copy it now. The secret is shown only once."</strong></p>
                    <pre class="log" tabindex="0"><code>{cmd}</code></pre>
                    <dl>
                        <dt>"Secret"</dt><dd><code class="secret">{t.secret.clone()}</code></dd>
                        <dt>"Agent CA fingerprint"</dt><dd><code class="secret">{t.ca_fingerprint.clone()}</code></dd>
                        <dt>"Agents report to"</dt><dd><code>{t.agent_endpoint.clone()}</code></dd>
                    </dl>
                    <button type="button" class="ghost" on:click=move |_| created.set(None)>"Done, hide the secret"</button>
                </section>
            }
        })}
        <h2 class="section-title">"Tokens"</h2>
        <DataTable label="Enrollment tokens">
            <thead><tr>
                <th scope="col">"Name"</th><th scope="col">"State"</th><th scope="col">"Hosts enrolled"</th>
                <th scope="col">"Expires (UTC)"</th><th scope="col" class="hide-md">"Created"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(tokens.get(), 6, "No tokens yet.", move |t| {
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
                    let which = (t.id.clone(), t.name.clone());
                    view! {
                        <tr>
                            <td><strong>{t.name.clone()}</strong></td>
                            <td>{badge(if usable { "badge ok" } else { "badge" }, capital(state))}</td>
                            <td class="tnum">{format!("{} of {}", t.uses, t.max_uses)}</td>
                            <td>{short_time(&t.expires_at)}</td>
                            <td class="hide-md">{ago(Some(&t.created_at))}</td>
                            <td class="right">{usable.then(|| view! {
                                <button type="button" class="ghost small" on:click=move |_| { doomed.set(which.clone()); revoking.set(true); }>"Revoke"</button>
                            })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=revoking title="Revoke this token?" confirm="Revoke token" danger=true
            on_confirm=move |()| revoke(doomed.get_untracked().0)>
            <p>"No more hosts can enroll with "{move || doomed.get().1}". Hosts that already enrolled are not affected."</p>
        </ConfirmDialog>
    }
}
