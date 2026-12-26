//! Accepted CVEs: requests, decisions and the exceptions in force.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_query_map;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    DataTable, DetailPanel, FilterDropdown, Icon, PageHeader, Pager, ago, badge, humanize,
    kev_badge, options, severity_badge, table_rows, thousands, use_toasts,
};
use crate::live::{self, use_live};
use crate::pages::short_time;
use crate::types::{Exception, Host, HostDetail, HostGroup, Page};

const PAGE: i64 = 50;

const REASONS: &[(&str, &str)] = &[
    ("accepted_risk", "The risk is accepted"),
    ("mitigated", "Another control protects the hosts"),
    ("not_affected", "The hosts are not affected"),
];

fn reason_label(kind: &str) -> &str {
    REASONS
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or(kind, |(_, l)| l)
}

fn status_badge(e: &Exception) -> AnyView {
    match e.status.as_str() {
        "requested" => badge("badge warn", "Waits for approval"),
        "approved" => badge("badge ok", "In force"),
        "ended" => {
            let why = match e.end_reason.as_deref() {
                Some("exploited") => "Ended: now exploited",
                Some("expired") => "Expired",
                Some("revoked") => "Ended early",
                Some("replaced") => "Renewed",
                Some("scope_removed") => "Host or group removed",
                _ => "Ended",
            };
            badge("badge", why)
        }
        other => badge("badge", humanize(other)),
    }
}

#[component]
pub fn ExceptionsPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let query = use_query_map();
    let reload = RwSignal::new(0u32);
    let status = RwSignal::new("active".to_owned());
    let offset = RwSignal::new(0i64);
    let can_triage = session.can("vulnerabilities.triage");
    let me = move || {
        session
            .0
            .with(|m| m.as_ref().map(|m| m.user.id.clone()).unwrap_or_default())
    };
    use_live().on(&[live::VULNERABILITIES], 5, move || {
        reload.update(|n| *n += 1);
    });
    let list = LocalResource::new(move || {
        reload.track();
        let url = format!(
            "/vulnerability-exceptions?limit={PAGE}&offset={}&status={}",
            offset.get(),
            api::enc(&status.get())
        );
        let url = url.trim_end_matches("&status=").to_owned();
        async move { api::get::<Page<Exception>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));

    // The request form, also opened by links that name the CVE.
    let err = RwSignal::new(None::<String>);
    let form = RwSignal::new(false);
    let text = |s: &str| RwSignal::new(s.to_owned());
    let (cve, package, scope) = (text(""), text(""), text("host"));
    let (host, group, kind) = (text(""), text(""), text("accepted_risk"));
    let (reason, days) = (text(""), text("90"));
    let busy = RwSignal::new(false);
    // Searched on the server; the host a link names is always offered.
    let find = text("");
    let linked = text("");
    let hosts = LocalResource::new(move || {
        let url = format!("/hosts?limit=200&search={}", api::enc(find.get().trim()));
        let link = linked.get();
        async move {
            let mut all = api::get::<Page<Host>>(&url)
                .await
                .map(|p| (p.items, p.total))
                .unwrap_or_default();
            if !link.is_empty()
                && !all.0.iter().any(|h| h.id == link)
                && let Ok(d) = api::get::<HostDetail>(&format!("/hosts/{}", api::enc(&link))).await
            {
                all.0.insert(0, d.host);
            }
            all
        }
    });
    let many = Memo::new(move |was: Option<&bool>| {
        was == Some(&true) || hosts.get().is_some_and(|(_, total)| total > 200)
    });
    let groups = LocalResource::new(|| async {
        api::get::<Vec<HostGroup>>("/host-groups")
            .await
            .unwrap_or_default()
    });
    let open_form = move |c: String, h: String, p: String| {
        cve.set(c);
        linked.set(h.clone());
        find.set(String::new());
        host.set(h);
        package.set(p);
        group.set(String::new());
        scope.set("host".into());
        kind.set("accepted_risk".into());
        reason.set(String::new());
        days.set("90".into());
        err.set(None);
        form.set(true);
    };
    Effect::new(move || {
        let (c, h, p) = query.with(|q| {
            let get = |k: &str| q.get(k).unwrap_or_default();
            (get("new"), get("host"), get("package"))
        });
        if can_triage && !c.is_empty() {
            open_form(c, h, p);
        }
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let (s, p) = (scope.get(), package.get());
        let only = |on: bool, id: String| if on { json!(id) } else { Value::Null };
        let body = json!({
            "cve_id": cve.get().trim(), "scope": s, "kind": kind.get(), "reason": reason.get().trim(),
            "package": only(!p.trim().is_empty(), p.trim().to_owned()),
            "agent_id": only(s == "host", host.get()), "group_id": only(s == "group", group.get()),
            "days": days.get().trim().parse::<i32>().unwrap_or(0),
        });
        busy.set(true);
        spawn_local(async move {
            let r = api::post::<Exception, _>("/vulnerability-exceptions", &body).await;
            busy.set(false);
            match r {
                Ok(e) => {
                    toasts.ok(format!(
                        "Requested for {}. Someone else has to approve it.",
                        e.cve_id
                    ));
                    form.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };

    // The decision panel.
    let panel = RwSignal::new(false);
    let shown = RwSignal::new(None::<Exception>);
    let comment = text("");
    let act = move |id: String, action: &'static str, done: &'static str| {
        let body = json!({ "comment": comment.get_untracked().trim() });
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            let path = format!("/vulnerability-exceptions/{}/{action}", api::enc(&id));
            let r = api::post::<Exception, _>(&path, &body).await;
            busy.set(false);
            match r {
                Ok(_) => {
                    toasts.ok(done);
                    panel.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let details = move || {
        let e = shown.get()?;
        let own = e.requested_by.as_deref() == Some(me().as_str());
        let id = StoredValue::new(e.id.clone());
        let requested = e.status == "requested";
        let in_force = e.status == "approved";
        Some(view! {
            <ErrorBanner err=err/>
            <p>{status_badge(&e)}" "{severity_badge(e.severity.as_deref())}{e.kev.then(|| view! { " "{kev_badge()} })}</p>
            <dl>
                <dt>"CVE"</dt><dd><a href=format!("/cves/{}", api::enc(&e.cve_id))>{e.cve_id.clone()}</a></dd>
                <dt>"Package"</dt><dd>{e.package.clone().unwrap_or_else(|| "Every affected package".into())}</dd>
                <dt>"Applies to"</dt><dd>{e.scope_name.clone()}</dd>
                <dt>"Open findings"</dt><dd>{thousands(e.findings)}</dd>
                <dt>"Why"</dt><dd>{reason_label(&e.kind).to_owned()}</dd>
                <dt>"Ends (UTC)"</dt><dd>{short_time(&e.expires_at)}</dd>
                <dt>"Requested"</dt><dd>{format!("{} by {}", short_time(&e.requested_at), e.requester_name)}</dd>
                {e.decided_at.as_deref().zip(e.decider_name.clone()).map(|(t, n)| view! {
                    <dt>"Decided"</dt><dd>{format!("{} by {n}", short_time(t))}</dd>
                })}
                {e.decision_comment.clone().map(|c| view! { <dt>"Comment"</dt><dd class="pre-wrap">{c}</dd> })}
                {e.ended_at.as_deref().map(|t| view! { <dt>"Ended"</dt><dd>{short_time(t)}</dd> })}
            </dl>
            <h3>"Reason"</h3>
            <p class="pre-wrap">{e.reason.clone()}</p>
            {(can_triage && (requested || in_force)).then(|| view! {
                <div class="form-grid">
                    <label>"Comment (optional)"
                        <textarea rows="3" maxlength="2000" prop:value=move || comment.get()
                            on:input=move |ev| comment.set(event_target_value(&ev))></textarea></label>
                    {requested.then(|| view! {
                        <p class="muted small">"Once approved, these findings no longer count as open, overdue or alerting until the end date. They stay in the lists under Accepted."</p>
                    })}
                    <div class="form-row">
                        {requested.then(|| view! {
                            <button type="button" disabled=move || busy.get()
                                on:click=move |_| act(id.get_value(), "approve", "Approved. Counts follow within a minute.")>"Approve"</button>
                            <button type="button" class="ghost" disabled=move || busy.get()
                                on:click=move |_| act(id.get_value(), "reject", "Rejected.")>"Reject"</button>
                        })}
                        {(requested && own).then(|| view! {
                            <button type="button" class="ghost" disabled=move || busy.get()
                                on:click=move |_| act(id.get_value(), "end", "Request withdrawn.")>"Withdraw"</button>
                        })}
                        {in_force.then(|| view! {
                            <button type="button" class="danger" disabled=move || busy.get()
                                on:click=move |_| act(id.get_value(), "end", "Ended. The findings count again within a minute.")>"End now"</button>
                        })}
                    </div>
                </div>
            })}
        })
    };

    view! {
        <a class="back" href="/vulnerabilities"><Icon name="arrow-left" class="icon sm"/>"Vulnerabilities"</a>
        <PageHeader title="Accepted CVEs"
            subtitle="CVEs that stay unpatched on purpose: with a reason, approved by a second person, and always with an end date.">
            <Show when=move || can_triage>
                <button type="button" on:click=move |_| open_form(String::new(), String::new(), String::new())>
                    <Icon name="plus" class="icon sm"/>"Request"</button>
            </Show>
        </PageHeader>
        <div class="toolbar">
            <FilterDropdown label="Status" value=status offset=offset options=options(&[
                ("active", "Waiting and in force"), ("requested", "Waits for approval"), ("approved", "In force"),
                ("rejected", "Rejected"), ("withdrawn", "Withdrawn"), ("ended", "Ended"), ("", "All")])/>
        </div>
        <DataTable label="Accepted CVEs" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"CVE"</th><th scope="col">"Applies to"</th><th scope="col">"Status"</th>
                <th scope="col" class="num">"Findings"</th><th scope="col" class="hide-md">"Why"</th>
                <th scope="col">"Ends"</th><th scope="col" class="hide-lg">"Requested"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 8, "No accepted CVEs match this filter.", move |e| {
                    let copy = e.clone();
                    let label = format!("Details of {} on {}", e.cve_id, e.scope_name);
                    let review = can_triage && e.status == "requested";
                    view! {
                        <tr>
                            <td class="nowrap"><a href=format!("/cves/{}", api::enc(&e.cve_id))>{e.cve_id.clone()}</a>
                                {e.kev.then(|| view! { " "{kev_badge()} })}
                                <div class="muted small">{e.package.clone()}</div></td>
                            <td>{e.scope_name.clone()}</td>
                            <td>{status_badge(&e)}</td>
                            <td class="num">{thousands(e.findings)}</td>
                            <td class="hide-md">{reason_label(&e.kind).to_owned()}</td>
                            <td class="nowrap">{short_time(&e.expires_at).chars().take(10).collect::<String>()}</td>
                            <td class="hide-lg">{ago(Some(&e.requested_at))}<div class="muted small">{e.requester_name.clone()}</div></td>
                            <td class="right"><button type="button" class="ghost small" aria-label=label on:click=move |_| {
                                shown.set(Some(copy.clone()));
                                comment.set(String::new());
                                err.set(None);
                                panel.set(true);
                            }>{if review { "Review" } else { "Details" }}</button></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=panel title=Signal::derive(move || shown.get().map(|e| e.cve_id).unwrap_or_default())>
            {details}
        </DetailPanel>
        <DetailPanel open=form title="Accept a CVE">
            <ErrorBanner err=err/>
            <form on:submit=submit class="form-grid" autocomplete="off">
                <div class="form-row">
                    <label>"CVE" <input required maxlength="30" placeholder="CVE-2026-12345" prop:value=move || cve.get()
                        on:input=move |e| cve.set(event_target_value(&e))/></label>
                    <label>"Package" <input maxlength="256" placeholder="Every affected package" prop:value=move || package.get()
                        on:input=move |e| package.set(event_target_value(&e))/></label>
                </div>
                <div class="form-row">
                    <label>"Applies to"
                        <select prop:value=move || scope.get() on:change=move |e| scope.set(event_target_value(&e))>
                            <option value="host">"One host"</option>
                            <option value="group">"A host group"</option>
                            <option value="all">"All hosts"</option>
                        </select></label>
                    <Show when=move || scope.get() == "host" && many.get()>
                        <label>"Find host" <input type="search" placeholder="Hostname or IP" prop:value=move || find.get()
                            on:change=move |e| find.set(event_target_value(&e))/></label>
                    </Show>
                    <Show when=move || scope.get() == "host">
                        <label>"Host"
                            <select required prop:value=move || { hosts.track(); host.get() } on:change=move |e| host.set(event_target_value(&e))>
                                <option value="">"Choose a host"</option>
                                {move || hosts.get().unwrap_or_default().0.into_iter().map(|h| {
                                    let id = h.id.clone();
                                    view! { <option value=h.id selected=move || host.get() == id>{h.hostname}</option> }
                                }).collect_view()}
                            </select></label>
                    </Show>
                    <Show when=move || scope.get() == "group">
                        <label>"Host group"
                            <select required prop:value=move || { groups.track(); group.get() } on:change=move |e| group.set(event_target_value(&e))>
                                <option value="">"Choose a group"</option>
                                {move || groups.get().unwrap_or_default().into_iter().map(|g| {
                                    let id = g.id.clone();
                                    view! { <option value=g.id selected=move || group.get() == id>{g.name}</option> }
                                }).collect_view()}
                            </select></label>
                    </Show>
                </div>
                <div class="form-row">
                    <label>"Why"
                        <select prop:value=move || kind.get() on:change=move |e| kind.set(event_target_value(&e))>
                            {REASONS.iter().map(|(k, l)| view! { <option value=*k>{*l}</option> }).collect_view()}
                        </select></label>
                    <label>"Ends after (days)" <input type="number" required min="1" max="365" prop:value=move || days.get()
                        on:input=move |e| days.set(event_target_value(&e))/></label>
                </div>
                <label>"Reason" <textarea required rows="5" minlength="10" maxlength="2000"
                    placeholder="Why it stays unpatched, and what protects the hosts until then"
                    prop:value=move || reason.get() on:input=move |e| reason.set(event_target_value(&e))></textarea></label>
                <Show when=move || scope.get() == "group">
                    <p class="muted small">"Covers the hosts that are in the group when it is approved. Hosts added later need a new request."</p>
                </Show>
                <p class="muted small">"Someone else has to approve it. It ends early if the CVE becomes known to be exploited."</p>
                <div><button type="submit" disabled=move || busy.get()>"Request approval"</button></div>
            </form>
        </DetailPanel>
    }
}
