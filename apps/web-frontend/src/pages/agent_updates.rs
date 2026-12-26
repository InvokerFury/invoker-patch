//! Signed agent releases: what is uploaded, where it runs, and rollout.
//! Uploading happens from the signing machine (CLI + API token); this page
//! never sees a private key.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::use_session;
use crate::components::{
    ConfirmDialog, DataTable, PageHeader, ago, badge, loading_block, table_rows, use_toasts,
};
use crate::types::{AgentRelease, ReleaseKeys, Rollout};

fn mib(bytes: i64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

fn rollout_summary(r: &Rollout) -> String {
    let mut parts = vec![format!("{} host(s) queued", r.queued.len())];
    for (n, what) in [
        (r.up_to_date, "already up to date"),
        (r.busy, "already updating"),
        (r.other_target, "other architecture"),
        (r.unknown_version, "unknown version"),
        (r.not_active, "not active"),
    ] {
        if n > 0 {
            parts.push(format!("{n} {what}"));
        }
    }
    parts.join(", ")
}

#[component]
pub fn AgentUpdatesPage() -> impl IntoView {
    let session = use_session();
    let can_update = move || session.can("agents.update");
    let reload = RwSignal::new(0u32);
    let toasts = use_toasts();
    let rolling = RwSignal::new(false);
    let withdrawing = RwSignal::new(false);
    let chosen = RwSignal::new(None::<AgentRelease>);
    let releases = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<AgentRelease>>("/agent-releases").await }
    });
    let keys =
        LocalResource::new(|| async { api::get::<ReleaseKeys>("/agent-releases/keys").await });

    let rollout = move |id: String| {
        spawn_local(async move {
            match api::post::<Rollout, _>(&format!("/agent-releases/{id}/rollout"), &json!({}))
                .await
            {
                Ok(r) => {
                    toasts.ok(format!("Rollout started: {}.", rollout_summary(&r)));
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let withdraw = move |id: String| {
        spawn_local(async move {
            match api::post::<serde_json::Value, _>(
                &format!("/agent-releases/{id}/withdraw"),
                &json!({}),
            )
            .await
            {
                Ok(v) => {
                    toasts.ok(format!(
                        "Release withdrawn; {} queued update(s) cancelled.",
                        v["cancelled_jobs"].as_u64().unwrap_or(0)
                    ));
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };

    let id = move || chosen.get_untracked().map(|r| r.id);
    let what = move || {
        chosen.with(|r| {
            r.as_ref()
                .map(|r| format!("{} for {}", r.version, r.target))
                .unwrap_or_default()
        })
    };
    view! {
        <PageHeader title="Agent updates" subtitle="Signed agent releases, where each one runs, and rollout to older hosts."/>
        <section class="card">
            <div class="card-head"><h2>"How agent updates are trusted"</h2></div>
            <p class="lead">"Releases are signed offline with a release key. The server only accepts releases signed by a configured key, "
               "and each agent checks the signature again against the keys in its own agent.toml before installing. "
               "A new version must reach the server within 10 minutes, or the agent restores the previous binary."</p>
            <p>"Release keys accepted by this server: "
                {move || match keys.get() {
                    None => loading_block(),
                    Some(Ok(k)) if k.key_ids.is_empty() => view! { <strong>"none (uploads are disabled)"</strong> }.into_any(),
                    Some(Ok(k)) => view! { <code>{k.key_ids.join(", ")}</code> }.into_any(),
                    Some(Err(e)) => view! { <span class="t-bad">{e.message}</span> }.into_any(),
                }}
            </p>
            <details>
                <summary>"Publish a release"</summary>
                <pre><code>{"invoker-api agent-release sign --key release.key \\\n    --binary ./invoker-agent --version 0.2.0 --out release.json\ncurl -H \"Authorization: Bearer $INVOKER_API_TOKEN\" -H 'Content-Type: application/json' \\\n    --data-binary @release.json https://patch.example.com/api/v1/agent-releases"}</code></pre>
            </details>
        </section>
        <DataTable label="Agent releases">
            <thead><tr>
                <th scope="col">"Version"</th><th scope="col" class="hide-md">"Signed by"</th><th scope="col">"Uploaded"</th>
                <th scope="col">"Hosts on it"</th><th scope="col">"Older hosts"</th>
                <th scope="col">"Updates"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(releases.get(), 7, "No releases uploaded yet.", move |r| {
                    let withdrawn = r.withdrawn_at.is_some();
                    let sv = StoredValue::new(r.clone());
                    let older = r.hosts_older;
                    view! {
                        <tr>
                            <td><strong>{r.version.clone()}</strong>{withdrawn.then(|| view! { " "{badge("badge", "Withdrawn")} })}
                                <div class="muted small" title=r.sha256.clone()>{format!("{}, {}", r.target, mib(r.size_bytes))}</div></td>
                            <td class="hide-md"><code>{r.key_id.clone()}</code></td>
                            <td>{ago(Some(&r.uploaded_at))}{r.uploaded_by.clone().map(|u| view! { <div class="muted small">{format!("by {u}")}</div> })}</td>
                            <td class="tnum">{r.hosts_running}</td>
                            <td class="tnum">{older}</td>
                            <td>{format!("{} running, {} done", r.jobs_in_progress, r.jobs_succeeded)}
                                {(r.jobs_failed > 0).then(|| view! { " "{badge("badge bad", format!("{} failed", r.jobs_failed))} })}</td>
                            <td class="right"><Show when=move || can_update() && !withdrawn>
                                <div class="row-actions">
                                    <button type="button" class="small" disabled=older == 0
                                        on:click=move |_| { chosen.set(Some(sv.get_value())); rolling.set(true); }>"Roll out"</button>
                                    {session.can_shared("agents.update").then(|| view! {
                                        <button type="button" class="ghost small"
                                            on:click=move |_| { chosen.set(Some(sv.get_value())); withdrawing.set(true); }>"Withdraw"</button>
                                    })}
                                </div>
                            </Show></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=rolling title="Roll out this release?" confirm="Roll out"
            on_confirm=move |()| if let Some(i) = id() { rollout(i) }>
            <p>{what}" is offered to "{move || chosen.get().map(|r| r.hosts_older)}" host(s) on an older version. Each agent verifies it and goes back to its previous version if the new one fails."</p>
        </ConfirmDialog>
        <ConfirmDialog open=withdrawing title="Withdraw this release?" confirm="Withdraw" danger=true
            on_confirm=move |()| if let Some(i) = id() { withdraw(i) }>
            <p>{what}" is no longer offered and queued updates are cancelled. Hosts already running it keep it."</p>
        </ConfirmDialog>
    }
}
