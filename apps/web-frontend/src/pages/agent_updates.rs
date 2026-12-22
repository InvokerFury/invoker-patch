//! Signed agent releases: what is uploaded, where it runs, and rollout.
//! Uploading happens from the signing machine (CLI + API token); this page
//! never sees a private key.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{EmptyState, error_box, loading_rows};
use crate::pages::short_time;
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
    let err = RwSignal::new(None::<String>);
    let notice = RwSignal::new(None::<String>);
    // Release id awaiting a second click to confirm the rollout.
    let arming = RwSignal::new(None::<String>);
    let releases = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<AgentRelease>>("/agent-releases").await }
    });
    let keys =
        LocalResource::new(|| async { api::get::<ReleaseKeys>("/agent-releases/keys").await });

    let rollout = move |id: String| {
        err.set(None);
        arming.set(None);
        spawn_local(async move {
            match api::post::<Rollout, _>(&format!("/agent-releases/{id}/rollout"), &json!({}))
                .await
            {
                Ok(r) => {
                    notice.set(Some(format!("Rollout started: {}.", rollout_summary(&r))));
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let withdraw = move |id: String| {
        err.set(None);
        spawn_local(async move {
            match api::post::<serde_json::Value, _>(
                &format!("/agent-releases/{id}/withdraw"),
                &json!({}),
            )
            .await
            {
                Ok(v) => {
                    notice.set(Some(format!(
                        "Release withdrawn; {} queued update(s) cancelled.",
                        v["cancelled_jobs"].as_u64().unwrap_or(0)
                    )));
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    view! {
        <h1>"Agent updates"</h1>
        <ErrorBanner err=err/>
        {move || notice.get().map(|n| view! { <p class="notice" role="status">{n}</p> })}
        <section class="card">
            <h2>"How agent updates are trusted"</h2>
            <p>"Releases are signed offline with a release key. The server only accepts releases signed by a configured key, "
               "and each agent checks the signature again against the keys in its own agent.toml before installing. "
               "A new version must reach the server within 10 minutes, or the agent restores the previous binary."</p>
            <p>"Release keys accepted by this server: "
                {move || keys.get().map(|r| match r {
                    Ok(k) if k.key_ids.is_empty() => view! { <strong>"none (uploads are disabled)"</strong> }.into_any(),
                    Ok(k) => view! { <code>{k.key_ids.join(", ")}</code> }.into_any(),
                    Err(e) => view! { <span class="error">{e.message}</span> }.into_any(),
                })}
            </p>
            <details>
                <summary>"Publish a release"</summary>
                <pre><code>{"invoker-api agent-release sign --key release.key \\\n    --binary ./invoker-agent --version 0.2.0 --out release.json\ncurl -H \"Authorization: Bearer $INVOKER_API_TOKEN\" -H 'Content-Type: application/json' \\\n    --data-binary @release.json https://patch.example.com/api/v1/agent-releases"}</code></pre>
            </details>
        </section>
        <div class="table-card"><div class="table-scroll"><table>
            <caption class="sr-only">"Agent releases"</caption>
            <thead><tr>
                <th scope="col">"Version"</th><th scope="col">"Target"</th><th scope="col">"Size"</th>
                <th scope="col">"Signed by"</th><th scope="col">"Uploaded (UTC)"</th>
                <th scope="col">"Hosts on it"</th><th scope="col">"Older hosts"</th>
                <th scope="col">"Updates"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || releases.get().map_or_else(|| loading_rows(9), |res| match res {
                    Err(e) => view! { <tr><td colspan="9">{error_box(&e)}</td></tr> }.into_any(),
                    Ok(list) if list.is_empty() => view! { <tr><td colspan="9"><EmptyState icon="search" title="No releases uploaded yet."/></td></tr> }.into_any(),
                    Ok(list) => list.into_iter().map(|r| {
                        let withdrawn = r.withdrawn_at.is_some();
                        let id_roll = r.id.clone();
                        let id_arm = r.id.clone();
                        let id_check = r.id.clone();
                        let id_wd = r.id.clone();
                        let older = r.hosts_older;
                        view! {
                            <tr>
                                <td><strong>{r.version.clone()}</strong>
                                    {withdrawn.then(|| view! { " " <span class="badge">"withdrawn"</span> })}</td>
                                <td>{r.target.clone()}</td>
                                <td title=r.sha256.clone()>{mib(r.size_bytes)}</td>
                                <td><code>{r.key_id.clone()}</code></td>
                                <td>{short_time(&r.uploaded_at)} {r.uploaded_by.clone().map(|u| format!(" by {u}"))}</td>
                                <td>{r.hosts_running}</td>
                                <td>{r.hosts_older}</td>
                                <td>{format!("{} running, {} done, {} failed", r.jobs_in_progress, r.jobs_succeeded, r.jobs_failed)}</td>
                                <td>
                                    <Show when=move || can_update() && !withdrawn>
                                        {
                                            let id_roll = id_roll.clone();
                                            let id_arm = id_arm.clone();
                                            let id_check = id_check.clone();
                                            let id_wd = id_wd.clone();
                                            view! {
                                                {move || if arming.get().as_deref() == Some(id_check.as_str()) {
                                                    let id = id_roll.clone();
                                                    view! {
                                                        <button on:click=move |_| rollout(id.clone())>
                                                            {format!("Confirm: update {older} host(s)")}
                                                        </button>
                                                        <button class="ghost" on:click=move |_| arming.set(None)>"Cancel"</button>
                                                    }.into_any()
                                                } else {
                                                    let id = id_arm.clone();
                                                    view! {
                                                        <button disabled=older == 0 on:click=move |_| arming.set(Some(id.clone()))>"Roll out"</button>
                                                    }.into_any()
                                                }}
                                                <button class="ghost" on:click=move |_| withdraw(id_wd.clone())>"Withdraw"</button>
                                            }
                                        }
                                    </Show>
                                </td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table></div></div>
    }
}
