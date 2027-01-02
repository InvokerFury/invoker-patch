use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::ErrorBanner;
use crate::components::{
    ConfirmDialog, DataTable, Icon, PageHeader, ago, badge, capital, table_rows, use_toasts,
};
use crate::time::{heading, short_time};
use crate::types::{CreatedEnrollmentToken, EnrollmentToken};

fn origin() -> String {
    web_sys::window()
        .and_then(|w| w.location().origin().ok())
        .unwrap_or_else(|| "https://patch.example.com".into())
}

/// The installer of a server without its own certificate creates a private CA.
/// No public CA can be assumed for an address without a DNS name.
fn likely_private_ca(origin: &str) -> bool {
    let host = origin.split("://").last().unwrap_or(origin);
    let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
    host.starts_with('[')
        || !host.contains('.')
        || host.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Everything to run on a host: download, check and install the agent of this
/// server's version, and enroll.
fn install_command(
    t: &CreatedEnrollmentToken,
    origin: &str,
    private_ca: bool,
    again: bool,
) -> String {
    let mut cmd = format!(
        "V={}\n\
         AGENT=invoker-agent-$V-$(uname -m)-linux-musl\n\
         BASE=https://github.com/InvokerFury/invoker-patch/releases/download/v$V\n\
         curl -fLO $BASE/$AGENT -fLO $BASE/invoker-deploy-$V.tar.gz -fLO $BASE/SHA256SUMS\n\
         sha256sum --check --ignore-missing SHA256SUMS && chmod +x $AGENT && tar xzf invoker-deploy-$V.tar.gz && \\\n\
         sudo INVOKER_ENROLL_TOKEN='{}' ./deploy/scripts/install-agent.sh \\\n    \
             --binary ./$AGENT \\\n    \
             --server {origin} \\\n    \
             --ca-fingerprint {}",
        env!("CARGO_PKG_VERSION"),
        t.secret,
        t.ca_fingerprint
    );
    if private_ca {
        cmd.push_str(" \\\n    --api-ca-file ./ca.pem");
    }
    if again {
        cmd.push_str(" \\\n    --reenroll");
    }
    cmd
}

/// A new token with the commands to run. `again` is for a host that may have
/// an agent already.
#[component]
pub fn TokenCard(
    token: CreatedEnrollmentToken,
    #[prop(optional)] again: bool,
    #[prop(into)] on_done: Callback<()>,
) -> impl IntoView {
    let private_ca = RwSignal::new(likely_private_ca(&origin()));
    let t = token;
    let command = {
        let t = t.clone();
        move || install_command(&t, &origin(), private_ca.get(), again)
    };
    view! {
        <section class="card notice" role="status">
            <h2>"Token created: "{t.token.name.clone()}</h2>
            <p><strong>"Copy it now. The secret is shown only once."</strong></p>
            <label class="check"><input type="checkbox" prop:checked=move || private_ca.get()
                on:change=move |e| private_ca.set(event_target_checked(&e))/>
                "The server uses its own private CA"</label>
            <p class="muted">{move || if private_ca.get() {
                "First copy /etc/invoker/tls/ca.pem from the server into the folder on the host where you run the command. Never copy ca.key."
            } else {
                "The certificate of the server must be trusted by the host."
            }}</p>
            <p>{if again { "Run all lines together on the machine that is to be this host:" } else { "Run all lines together on each host:" }}</p>
            <pre class="log" tabindex="0"><code>{command}</code></pre>
            <dl>
                <dt>"Secret"</dt><dd><code class="secret">{t.secret.clone()}</code></dd>
                <dt>"Agent CA fingerprint"</dt><dd><code class="secret">{t.ca_fingerprint.clone()}</code></dd>
                <dt>"Agents report to"</dt><dd><code>{t.agent_endpoint.clone()}</code></dd>
            </dl>
            <button type="button" class="ghost" on:click=move |_| on_done.run(())>"Done, hide the secret"</button>
        </section>
    }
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
                    <li><strong>"Install the agent"</strong><span class="muted">"Run the commands shown here on each host. They download the agent and check it."</span></li>
                    <li><strong>"The host appears"</strong><span class="muted">"Each host gets its own certificate, so it can be revoked on its own."</span></li>
                </ol>
                <a class="button" href="/hosts">"View hosts"</a>
            </section>
        </div>
        {move || created.get().map(|t| view! { <TokenCard token=t on_done=move |()| created.set(None)/> })}
        <h2 class="section-title">"Tokens"</h2>
        <DataTable label="Enrollment tokens">
            <thead><tr>
                <th scope="col">"Name"</th><th scope="col">"State"</th><th scope="col">"Hosts enrolled"</th>
                <th scope="col">{heading("Expires")}</th><th scope="col" class="hide-md">"Created"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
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
