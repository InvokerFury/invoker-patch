//! Security incidents: related events as one case, what makes it urgent, and
//! what people decided. Titles and hosts come from outside: plain text only.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_params_map, use_query_map};
use serde_json::{Value, json};

use crate::api::{self, ApiError};
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, FilterCheck, FilterDropdown, Icon,
    PageHeader, Pager, SearchInput, ago, badge, error_box, loading_block, options, severity_badge,
    table_rows, thousands, use_shell, use_toasts,
};
use crate::live::every;
use crate::pages::ai::triage;
use crate::pages::short_time;
use crate::types::{
    AiQuestion, AiStatus, Incident, IncidentAssignee, IncidentDetail, IncidentEvidence,
    IncidentMute, IncidentMutes, Page,
};

const PAGE: i64 = 25;

const STATUSES: &[(&str, &str)] = &[
    ("open", "Open"),
    ("new", "New"),
    ("investigating", "Investigating"),
    ("contained", "Contained"),
    ("closed", "Closed"),
    ("", "All"),
];

const SEVERITIES: &[(&str, &str)] = &[
    ("", "All severities"),
    ("critical", "Critical"),
    ("high", "High"),
    ("medium", "Medium"),
    ("low", "Low"),
];

const VERDICTS: &[(&str, &str, &str)] = &[
    ("true_positive", "Real attack", "It was hostile."),
    (
        "false_positive",
        "False alarm",
        "The source was wrong: this did not happen, or not like that.",
    ),
    (
        "benign",
        "Harmless activity",
        "It happened, and it was allowed, such as a scan of your own.",
    ),
];

pub fn verdict_name(v: &str) -> &str {
    VERDICTS.iter().find(|(k, ..)| *k == v).map_or(v, |v| v.1)
}

fn status_badge(status: &str, verdict: Option<&str>) -> AnyView {
    match (status, verdict) {
        ("new", _) => badge("badge warn", "New"),
        ("investigating", _) => badge("badge", "Investigating"),
        ("contained", _) => badge("badge", "Contained"),
        (_, Some(v)) => badge("badge ok", format!("Closed: {}", verdict_name(v))),
        _ => badge("badge", "Closed"),
    }
}

fn href(id: &str) -> String {
    format!("/soc/incidents/{}", api::enc(id))
}

fn host(name: Option<&str>, agent: Option<&str>) -> AnyView {
    match (name.map(str::to_owned), agent) {
        (Some(h), Some(id)) => {
            view! { <A href=format!("/hosts/{id}?tab=events")>{h}</A> }.into_any()
        }
        (Some(h), None) => h.into_any(),
        _ => "—".into_any(),
    }
}

#[component]
fn Tabs() -> impl IntoView {
    // Mutes are not about the hosts of a user.
    let session = use_session();
    (!session.limited()).then(|| {
        view! {
            <nav class="tabs" aria-label="Incidents">
                <A href="/soc/incidents" attr:class="tab">"Incidents"</A>
                <A href="/soc/mutes" attr:class="tab">"Muted rules"</A>
            </nav>
        }
    })
}

#[component]
pub fn IncidentsPage() -> impl IntoView {
    let offset = RwSignal::new(0i64);
    let search = RwSignal::new(String::new());
    let status = RwSignal::new("open".to_owned());
    let severity = RwSignal::new(String::new());
    let unassigned = RwSignal::new(false);
    let reload = RwSignal::new(0u32);
    every(15, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/soc/incidents?limit={PAGE}&offset={}", offset.get());
        for (k, v) in [
            ("status", status.get()),
            ("severity", severity.get()),
            ("search", search.get()),
        ] {
            if !v.trim().is_empty() {
                url.push_str(&format!("&{k}={}", api::enc(v.trim())));
            }
        }
        if unassigned.get() {
            url.push_str("&unassigned=true");
        }
        async move { api::get::<Page<Incident>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    let empty = move || {
        let filtered =
            !search.with(String::is_empty) || !severity.with(String::is_empty) || unassigned.get();
        match (filtered, status.get().as_str()) {
            (true, _) => "No incident matches the filters.",
            (_, "open") => {
                "No open incidents. An event of a severity chosen under Event sources opens one."
            }
            _ => "No incidents.",
        }
    };
    view! {
        <PageHeader title="Incidents" subtitle="Security events that belong together, most urgent first."/>
        <Tabs/>
        <div class="toolbar">
            <SearchInput value=search offset=offset placeholder="Title, host or number"/>
            <FilterDropdown label="Status" value=status offset=offset options=options(STATUSES)/>
            <FilterDropdown label="Severity" value=severity offset=offset options=options(SEVERITIES)/>
            <FilterCheck label="Nobody assigned" value=unassigned offset=offset/>
        </div>
        <DataTable label="Incidents" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Incident"</th><th scope="col" class="num">"Priority"</th><th scope="col">"Severity"</th>
                <th scope="col" class="hide-sm">"Host"</th><th scope="col" class="hide-sm">"Status"</th>
                <th scope="col" class="num hide-md">"Events"</th><th scope="col" class="hide-md">"Last event"</th>
                <th scope="col" class="hide-md">"Assigned to"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 8, empty(), |i| view! {
                    <tr>
                        <td class="desc"><A href=href(&i.id)><strong class="clip2">{format!("#{} {}", i.number, i.title)}</strong></A></td>
                        <td class="num">{i.priority}</td>
                        <td>{severity_badge(Some(&i.severity))}</td>
                        <td class="hide-sm">{host(i.host.as_deref(), i.agent_id.as_deref())}</td>
                        <td class="hide-sm">{status_badge(&i.status, i.verdict.as_deref())}</td>
                        <td class="num hide-md">{thousands(i.events)}</td>
                        <td class="hide-md">{ago(Some(&i.last_event_at))}</td>
                        <td class="hide-md">{i.assignee.unwrap_or_else(|| "—".into())}</td>
                    </tr>
                })}
            </tbody>
        </DataTable>
    }
}

/// Opens an incident with an event, for whoever may do that.
#[component]
pub fn OpenIncident(event: String) -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let navigate = use_navigate();
    let busy = RwSignal::new(false);
    let event = StoredValue::new(event);
    let open = move |_| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        let navigate = navigate.clone();
        spawn_local(async move {
            let body = json!({ "event_id": event.get_value() });
            match api::post::<Incident, _>("/soc/incidents", &body).await {
                Ok(i) => navigate(&href(&i.id), Default::default()),
                Err(e) => toasts.error(e.message),
            }
            busy.set(false);
        });
    };
    session.can("incidents.write").then(|| {
        view! {
            <p><button type="button" class="ghost" disabled=move || busy.get() on:click=open>
                <Icon name="alert" class="icon sm"/>"Open as incident"</button></p>
        }
    })
}

fn why(reason: &str) -> &'static str {
    match reason {
        "first" => "Opened the incident",
        "rule" => "Same rule, same host",
        "address" => "Same outside address, same host",
        "correlation" => "Linked by the source",
        _ => "Added by a person",
    }
}

#[component]
pub fn IncidentPage() -> impl IntoView {
    let session = use_session();
    let shell = use_shell();
    let toasts = use_toasts();
    let can_write = session.can("incidents.write");
    let params = use_params_map();
    let id = Memo::new(move |_| params.with(|p| p.get("id").unwrap_or_default()));
    let reload = RwSignal::new(0u32);
    every(15, move || reload.update(|n| *n += 1));
    let loaded = LocalResource::new(move || {
        reload.track();
        let url = format!("/soc/incidents/{}", api::enc(&id.get()));
        async move { api::get::<IncidentDetail>(&url).await }
    });
    // Drawn again only when something changed.
    let detail = Memo::new(move |_| loaded.get());
    Effect::new(move || {
        if let Some(Ok(d)) = detail.get() {
            shell
                .crumb
                .set(Some(format!("Incident #{}", d.incident.number)));
        }
    });
    // The incident that was loaded once. A later reload can fail without
    // taking away what somebody writes to the AI.
    let seen = RwSignal::new(String::new());
    Effect::new(move || {
        if let Some(Ok(d)) = detail.get() {
            seen.set(d.incident.id);
        }
    });
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let closing = RwSignal::new(false);
    let reopening = RwSignal::new(false);
    let muting = RwSignal::new(None::<IncidentEvidence>);
    let mute_open = RwSignal::new(false);
    let comment = RwSignal::new(String::new());
    let assignee = Memo::new(move |_| {
        detail
            .get()
            .and_then(Result::ok)
            .and_then(|d| d.incident.assignee_id)
            .unwrap_or_default()
    });
    // What the list of people shows.
    let choice = RwSignal::new(String::new());
    Effect::new(move || choice.set(assignee.get()));
    // Another incident on the same page: nothing written for this one may
    // end up there.
    Effect::new(move || {
        id.track();
        comment.set(String::new());
        err.set(None);
        muting.set(None);
        for panel in [closing, reopening, mute_open] {
            panel.set(false);
        }
    });
    // Sends one change and shows what became of it.
    let send = move |what: &'static str, body: Value, done: &'static str, after: Callback<()>| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        let path = format!("/soc/incidents/{}/{what}", api::enc(&id.get_untracked()));
        spawn_local(async move {
            let r = if what == "comments" {
                api::send::<(), _>("POST", &path, Some(&body)).await
            } else {
                api::post::<Incident, _>(&path, &body).await.map(|_| ())
            };
            busy.set(false);
            match r {
                Ok(()) => {
                    toasts.ok(done);
                    after.run(());
                }
                Err(e) => {
                    err.set(Some(e.message));
                    // What was chosen is not what is stored.
                    choice.set(assignee.get_untracked());
                }
            }
            reload.update(|n| *n += 1);
        });
    };
    let nothing = Callback::new(|()| ());
    let move_to = move |status: &'static str| {
        send("status", json!({ "status": status }), "Saved.", nothing);
    };
    let add_comment = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let after = Callback::new(move |()| comment.set(String::new()));
        send(
            "comments",
            json!({ "text": comment.get_untracked() }),
            "Comment added.",
            after,
        );
    };
    let people = LocalResource::new(move || {
        let url = format!("/soc/incidents/{}/assignees", api::enc(&id.get()));
        async move {
            if !can_write {
                return vec![];
            }
            api::get::<Vec<IncidentAssignee>>(&url)
                .await
                .unwrap_or_default()
        }
    });
    let status = Memo::new(move |_| {
        detail
            .get()
            .and_then(Result::ok)
            .map(|d| d.incident.status)
            .unwrap_or_default()
    });
    // `?event=` comes from a reference of the AI.
    let query = use_query_map();
    let marked = Memo::new(move |_| query.with(|q| q.get("event").unwrap_or_default()));
    let scrolled = StoredValue::new(String::new());
    Effect::new(move || {
        let event = marked.get();
        if detail.with(|d| !matches!(d, Some(Ok(_)))) || scrolled.with_value(|s| *s == event) {
            return;
        }
        scrolled.set_value(event.clone());
        // After the rows are there.
        request_animation_frame(move || {
            if let Some(row) = document().get_element_by_id(&event_row(&event)) {
                row.scroll_into_view();
            }
        });
    });
    let title = Signal::derive(move || match detail.get() {
        Some(Ok(d)) => format!("#{} {}", d.incident.number, d.incident.title),
        _ => "Incident".to_owned(),
    });
    let mute = move |e: &IncidentEvidence| {
        muting.set(Some(e.clone()));
        mute_open.set(true);
    };
    view! {
        <PageHeader title=title>
            <Show when=move || can_write && !status.with(String::is_empty)>
                {move || match status.get().as_str() {
                    "closed" => view! {
                        <button type="button" class="ghost" disabled=move || busy.get() on:click=move |_| reopening.set(true)>"Open again"</button>
                    }.into_any(),
                    s => {
                        let s = s.to_owned();
                        view! {
                            {(s != "investigating").then(|| view! {
                                <button type="button" class="ghost" disabled=move || busy.get() on:click=move |_| move_to("investigating")>"Investigate"</button>
                            })}
                            {(s != "contained").then(|| view! {
                                <button type="button" class="ghost" disabled=move || busy.get() on:click=move |_| move_to("contained")>"Mark contained"</button>
                            })}
                            <button type="button" disabled=move || busy.get() on:click=move |_| closing.set(true)>"Close"</button>
                        }.into_any()
                    }
                }}
            </Show>
        </PageHeader>
        <ErrorBanner err=err/>
        <Show when=move || id.with(|i| !i.is_empty() && *i == seen.get())>
            <Triage incident=id detail=detail/>
        </Show>
        {move || match detail.get() {
            None => loading_block(),
            Some(Err(e)) if e.status == 404 => view! {
                <EmptyState icon="alert" title="This incident does not exist, or is not about your hosts"/>
            }.into_any(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(d)) => {
                let i = d.incident;
                let shown = d.evidence.len() as i64;
                let has = i.assignee_id.clone().zip(i.assignee.clone());
                view! {
                    <div class="grid">
                        <section class="card">
                            <div class="card-head"><h2>"Summary"</h2></div>
                            <dl>
                                <dt>"Status"</dt><dd>{status_badge(&i.status, i.verdict.as_deref())}</dd>
                                <dt>"Severity"</dt><dd>{severity_badge(Some(&i.severity))}</dd>
                                <dt>"Host"</dt><dd>{host(i.host.as_deref(), i.agent_id.as_deref())}
                                    {(i.host.is_some() && i.agent_id.is_none()).then(|| view! { <div class="muted small">"Not matched to an enrolled host"</div> })}</dd>
                                <dt>"Events"</dt><dd>{thousands(i.events)}</dd>
                                <dt>"First event (UTC)"</dt><dd>{short_time(&i.first_event_at)}</dd>
                                <dt>"Last event (UTC)"</dt><dd>{short_time(&i.last_event_at)}</dd>
                                <dt>"Assigned to"</dt><dd>{if can_write {
                                    view! {
                                        <select aria-label="Assigned to" disabled=move || busy.get() on:change=move |e| {
                                            let v = event_target_value(&e);
                                            choice.set(v.clone());
                                            let user = (!v.is_empty()).then_some(v);
                                            send("assignee", json!({ "user_id": user }), "Saved.", nothing);
                                        }>
                                            <option value="" prop:selected=move || choice.with(String::is_empty)>"Nobody"</option>
                                            {move || {
                                                let mut all = people.get().unwrap_or_default();
                                                // Somebody who may no longer work on it.
                                                if let Some((id, name)) = &has && all.iter().all(|p| p.id != *id) {
                                                    all.push(IncidentAssignee { id: id.clone(), name: name.clone() });
                                                }
                                                all
                                            }.into_iter().map(|p| {
                                                let own = p.id.clone();
                                                view! { <option value=p.id prop:selected=move || choice.with(|a| *a == own)>{p.name}</option> }
                                            }).collect_view()}
                                        </select>
                                    }.into_any()
                                } else {
                                    i.assignee.clone().unwrap_or_else(|| "Nobody".into()).into_any()
                                }}</dd>
                            </dl>
                        </section>
                        <section class="card">
                            <div class="card-head"><h2>{format!("Priority {} of 100", i.priority)}</h2></div>
                            <table aria-label="What the priority is made of"><tbody>
                                {d.reasons.into_iter().map(|r| view! {
                                    <tr><td>{r.text}</td><td class="num">{format!("+{}", r.points)}</td></tr>
                                }).collect_view()}
                            </tbody></table>
                            {(!d.earlier.is_empty()).then(|| view! {
                                <h3 class="section-title">"Earlier incidents like this"</h3>
                                <ul>{d.earlier.into_iter().map(|e| view! {
                                    <li><A href=href(&e.id)>{format!("#{} {}", e.number, e.title)}</A>
                                        <span class="muted small">" "{e.verdict.as_deref().map(|v| verdict_name(v).to_owned())}", "{ago(e.closed_at.as_deref())}</span></li>
                                }).collect_view()}</ul>
                            })}
                        </section>
                    </div>
                    <h2 class="section-title">"Events"</h2>
                    {(i.events > shown).then(|| view! {
                        <p class="muted small">{format!("The first {} of {} events are kept with the incident.", thousands(shown), thousands(i.events))}</p>
                    })}
                    <DataTable label="Events of this incident">
                        <thead><tr>
                            <th scope="col">"Time (UTC)"</th><th scope="col">"Severity"</th><th scope="col">"Event"</th>
                            <th scope="col" class="hide-sm">"Why it is here"</th><th scope="col" class="hide-md">"From"</th>
                            <th scope="col" class="hide-md">"User"</th>
                            {(can_write && !session.limited()).then(|| view! { <th scope="col"><span class="sr-only">"Actions"</span></th> })}
                        </tr></thead>
                        <tbody>{d.evidence.into_iter().map(|e| {
                            let row = e.clone();
                            let dash = || "—".to_owned();
                            let label = format!("Mute the rule of {}", e.title);
                            let own = e.event_id.clone();
                            view! {
                                <tr id=event_row(&e.event_id) class:marked=move || marked.with(|m| *m == own)>
                                    <td class="nowrap">{e.occurred_at.get(..19).map(|t| t.replace('T', " "))}</td>
                                    <td>{severity_badge(Some(&e.severity))}</td>
                                    <td class="desc"><div class="clip2">{e.title}</div>
                                        <div class="muted small">{e.source_name}
                                            {(!e.techniques.is_empty()).then(|| format!(" · MITRE {}", e.techniques.join(", ")))}</div></td>
                                    <td class="hide-sm">{why(&e.reason)}</td>
                                    <td class="hide-md">{match e.source_ip {
                                        Some(ip) => view! { <a href=format!("/soc/events?ip={}&range=7d", api::enc(&ip))><code>{ip.clone()}</code></a> }.into_any(),
                                        None => dash().into_any(),
                                    }}</td>
                                    <td class="hide-md desc">{e.username.unwrap_or_else(dash)}</td>
                                    {(can_write && !session.limited()).then(|| view! {
                                        <td class="right"><button type="button" class="ghost small" aria-label=label on:click=move |_| mute(&row)>"Mute rule"</button></td>
                                    })}
                                </tr>
                            }
                        }).collect_view()}</tbody>
                    </DataTable>
                    <section class="card">
                        <div class="card-head"><h2>"Record"</h2></div>
                        <table aria-label="Record of this incident"><tbody>
                            {d.steps.into_iter().map(|s| view! {
                                <tr>
                                    <td class="nowrap muted small">{short_time(&s.at)}</td>
                                    <td class="desc pre-wrap">{s.text}<div class="muted small">{s.actor_name.unwrap_or_else(|| "Invoker".into())}</div></td>
                                </tr>
                            }).collect_view()}
                        </tbody></table>
                    </section>
                }.into_any()
            }
        }}
        // Outside of what is drawn again, so that a text is not lost.
        <Show when=move || can_write && !status.with(String::is_empty)>
            <form class="card form-grid" on:submit=add_comment>
                <label>"Comment"
                    <textarea required rows="3" maxlength="4000" prop:value=move || comment.get()
                        on:input=move |e| comment.set(event_target_value(&e))></textarea></label>
                <p class="muted small">"A comment stays in the record and cannot be changed."</p>
                <div><button type="submit" class="ghost" disabled=move || busy.get()>"Add comment"</button></div>
            </form>
        </Show>
        <DetailPanel open=closing title="Close incident">
            {move || closing.get().then(|| view! {
                <CloseForm busy=busy err=err on_close=move |body| {
                    send("status", body, "Closed.", Callback::new(move |()| closing.set(false)));
                }/>
            })}
        </DetailPanel>
        <DetailPanel open=reopening title="Open incident again">
            {move || reopening.get().then(|| view! {
                <NoteForm busy=busy err=err on_save=move |note: String| {
                    send("status", json!({ "status": "investigating", "note": note }), "Opened again.",
                        Callback::new(move |()| reopening.set(false)));
                }/>
            })}
        </DetailPanel>
        <DetailPanel open=mute_open title="Mute rule">
            {move || mute_open.get().then(|| muting.get()).flatten().map(|e| view! {
                <MuteForm event=e on_saved=move |()| { mute_open.set(false); toasts.ok("Muted."); }/>
            })}
        </DetailPanel>
    }
}

fn event_row(id: &str) -> String {
    format!("event-{id}")
}

type Loaded = Option<Result<IncidentDetail, ApiError>>;

/// What the AI suggests, for whoever may see it, and the form that asks it.
#[component]
fn Triage(incident: Memo<String>, detail: Memo<Loaded>) -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let can_run = session.can("runbooks.run");
    let may_ask = session.can("incidents.write") && session.can("ai.use");
    let reload = RwSignal::new(0u32);
    let list = LocalResource::new(move || {
        reload.track();
        let url = format!("/soc/incidents/{}/triages", api::enc(&incident.get()));
        async move { api::get::<Vec<AiQuestion>>(&url).await }
    });
    // Drawn again only when something changed. A failed reload keeps what
    // was there, says so, and is tried again.
    let good = RwSignal::new((String::new(), Vec::<AiQuestion>::new()));
    Effect::new(move || {
        if let Some(Ok(l)) = list.get() {
            let new = (incident.get_untracked(), l);
            if good.with_untracked(|g| *g != new) {
                good.set(new);
            }
        }
    });
    let shown = Memo::new(move |_| {
        good.with(|(i, l)| incident.with(|now| i == now).then(|| l.clone()))
            .unwrap_or_default()
    });
    let failed = Memo::new(move |_| matches!(list.get(), Some(Err(_))));
    let open = Memo::new(move |_| {
        shown.with(|l| {
            l.iter()
                .any(|q| matches!(q.status.as_str(), "waiting" | "running"))
        })
    });
    every(3, move || {
        if open.get_untracked() || failed.get_untracked() {
            reload.update(|n| *n += 1);
        }
    });
    let ai = LocalResource::new(move || async move {
        if !may_ask {
            return None;
        }
        api::get::<AiStatus>("/ai/status").await.ok()
    });
    let ready = Memo::new(move |_| ai.get().flatten().is_some_and(|s| s.ready));
    let closed = Memo::new(move |_| {
        detail.with(|d| matches!(d, Some(Ok(d)) if d.incident.status == "closed"))
    });
    let events = Memo::new(move |_| {
        detail.with(|d| match d {
            Some(Ok(d)) => d.incident.events,
            _ => 0,
        })
    });
    let host = Memo::new(move |_| {
        detail.with(|d| match d {
            Some(Ok(d)) => d.incident.agent_id.clone(),
            _ => None,
        })
    });
    let asking = RwSignal::new(false);
    let text = RwSignal::new(String::new());
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    // Nothing written for one incident may be sent for another.
    Effect::new(move || {
        incident.track();
        asking.set(false);
        text.set(String::new());
        err.set(None);
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        let path = format!(
            "/soc/incidents/{}/triages",
            api::enc(&incident.get_untracked())
        );
        let body = json!({ "question": text.get_untracked().trim() });
        spawn_local(async move {
            match api::post::<AiQuestion, _>(&path, &body).await {
                Ok(_) => {
                    asking.set(false);
                    text.set(String::new());
                    toasts.ok("The AI looks at the incident.");
                }
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
            reload.update(|n| *n += 1);
        });
    };
    let can_ask = move || ready.get() && !closed.get();
    let any = move || shown.with(|l| !l.is_empty());
    view! {
        <Show when=move || any() || can_ask()>
            <section class="card">
                <div class="card-head"><h2>"AI triage"</h2>
                    <Show when=move || can_ask() && !open.get()>
                        <button type="button" class="ghost small" on:click=move |_| asking.set(true)>
                            <Icon name="sparkle" class="icon sm"/>{move || if any() { "Ask again" } else { "Ask the AI" }}</button>
                    </Show>
                </div>
                <Show when=move || failed.get()>
                    <p class="muted small" role="status">"The newest state could not be loaded. Trying again."</p>
                </Show>
                <Show when=move || !any()>
                    <p class="muted">"The AI can suggest what this probably is, and name the events that show it. You decide."</p>
                </Show>
                {move || {
                    let mut l = shown.get().into_iter();
                    let newest = l.next()?;
                    let earlier: Vec<AiQuestion> = l.collect();
                    let host = host.get();
                    let one = move |q: &AiQuestion| {
                        let then = q.triage.as_ref().and_then(|t| t.events);
                        view! {
                            <p class="muted small">{format!("{} asked ", q.requester_name)}{ago(Some(&q.created_at))}{format!(": {}", q.question)}</p>
                            {then.map(|n| view! { <Show when=move || { events.get() > n }>
                                <div class="notice">"Events joined after this triage. It does not know them."</div>
                            </Show> })}
                            {triage(q, host.as_deref(), can_run)}
                        }
                    };
                    let count = earlier.len();
                    Some(view! {
                        {one(&newest)}
                        {(count > 0).then(|| view! {
                            <details class="table-view">
                                <summary>{format!("Earlier triages ({count})")}</summary>
                                {earlier.iter().map(&one).collect_view()}
                            </details>
                        })}
                    })
                }}
            </section>
        </Show>
        <DetailPanel open=asking title="Ask the AI about this incident">
            {move || asking.get().then(|| view! {
                <ErrorBanner err=err/>
                <form class="form-grid" on:submit=submit>
                    <p>"The AI looks at the events of this incident, earlier ones like it, and the host. It suggests a verdict or says that a person has to look. It cannot close the incident or change anything."</p>
                    <label>"What do you know about it? (optional)"
                        <textarea rows="3" maxlength="2000" placeholder="For example: is this the scan that we planned for tonight?" prop:value=move || text.get()
                            on:input=move |e| text.set(event_target_value(&e))></textarea></label>
                    <p class="muted small">"The result comes in the language that you write in. Everybody who sees the incident sees your text."</p>
                    <p class="muted small">{move || format!(
                        "Your text and what is looked up, such as host names, addresses, user names and titles of events, are sent to {}. Passwords, tokens, email addresses and card numbers are removed first, as far as they can be recognised.",
                        ai.get().flatten().map(|s| s.destinations.join(" or ")).unwrap_or_default())}</p>
                    <div><button type="submit" disabled=move || busy.get()><Icon name="send" class="icon sm"/>"Ask"</button></div>
                </form>
            })}
        </DetailPanel>
    }
}

#[component]
fn CloseForm(
    busy: RwSignal<bool>,
    err: RwSignal<Option<String>>,
    #[prop(into)] on_close: Callback<Value>,
) -> impl IntoView {
    let verdict = RwSignal::new(String::new());
    let note = RwSignal::new(String::new());
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        on_close.run(json!({
            "status": "closed", "verdict": verdict.get_untracked(), "note": note.get_untracked(),
        }));
    };
    view! {
        <ErrorBanner err=err/>
        <form class="form-grid" on:submit=submit>
            <label>"What was it?"
                <select required on:change=move |e| verdict.set(event_target_value(&e))>
                    <option value="" selected=true>"Choose"</option>
                    {VERDICTS.iter().map(|(k, l, _)| view! { <option value=*k>{*l}</option> }).collect_view()}
                </select></label>
            {move || VERDICTS.iter().find(|v| verdict.with(|c| v.0 == c)).map(|v| view! { <p class="muted small">{v.2}</p> })}
            <label>"What did you find?"
                <textarea required rows="4" maxlength="2000" prop:value=move || note.get()
                    on:input=move |e| note.set(event_target_value(&e))></textarea></label>
            <p class="muted small">"New events after this open a new incident, which shows this one as an earlier one."</p>
            <div><button type="submit" disabled=move || busy.get()>"Close incident"</button></div>
        </form>
    }
}

#[component]
fn NoteForm(
    busy: RwSignal<bool>,
    err: RwSignal<Option<String>>,
    #[prop(into)] on_save: Callback<String>,
) -> impl IntoView {
    let note = RwSignal::new(String::new());
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        on_save.run(note.get_untracked());
    };
    view! {
        <ErrorBanner err=err/>
        <form class="form-grid" on:submit=submit>
            <label>"Why?"
                <textarea required rows="4" maxlength="2000" prop:value=move || note.get()
                    on:input=move |e| note.set(event_target_value(&e))></textarea></label>
            <div><button type="submit" disabled=move || busy.get()>"Open again"</button></div>
        </form>
    }
}

#[component]
fn MuteForm(event: IncidentEvidence, #[prop(into)] on_saved: Callback<()>) -> impl IntoView {
    let id = StoredValue::new(event.event_id);
    let days = RwSignal::new("7".to_owned());
    let every_host = RwSignal::new(event.host.is_none());
    let reason = RwSignal::new(String::new());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        busy.set(true);
        let body = json!({
            "event_id": id.get_value(), "every_host": every_host.get_untracked(),
            "days": days.get_untracked().parse::<i32>().unwrap_or(0), "reason": reason.get_untracked(),
        });
        spawn_local(async move {
            let r = api::post::<IncidentMute, _>("/soc/mutes", &body).await;
            busy.set(false);
            match r {
                Ok(_) => on_saved.run(()),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <p class="desc"><strong>{event.title}</strong></p>
        <p>"Its events are still stored and can be searched, but open no incident and join none."</p>
        <ErrorBanner err=err/>
        <form class="form-grid" on:submit=submit>
            {event.host.map(|h| view! {
                <label>"Where"
                    <select on:change=move |e| every_host.set(event_target_value(&e) == "all")>
                        <option value="one" selected=true>{format!("Only on {h}")}</option>
                        <option value="all">"On every host"</option>
                    </select></label>
            })}
            <label>"For how many days"
                <input type="number" required min="1" max="365" prop:value=move || days.get()
                    on:input=move |e| days.set(event_target_value(&e))/></label>
            <label>"Reason"
                <textarea required rows="3" maxlength="500" prop:value=move || reason.get()
                    on:input=move |e| reason.set(event_target_value(&e))></textarea></label>
            <div><button type="submit" disabled=move || busy.get()>"Mute"</button></div>
        </form>
    }
}

#[component]
pub fn MutesPage() -> impl IntoView {
    let can_write = use_session().can("incidents.write");
    let toasts = use_toasts();
    let reload = RwSignal::new(0u32);
    let list = LocalResource::new(move || {
        reload.track();
        async {
            api::get::<IncidentMutes>("/soc/mutes")
                .await
                .map(|m| m.items)
        }
    });
    let target = RwSignal::new(None::<IncidentMute>);
    let ending = RwSignal::new(false);
    let end = move |()| {
        let Some(m) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("/soc/mutes/{}", api::enc(&m.id))).await {
                Ok(()) => toasts.ok("The rule opens incidents again."),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    view! {
        <PageHeader title="Muted rules" subtitle="Rules that open no incidents until a date. Their events are still stored."/>
        <Tabs/>
        <DataTable label="Muted rules">
            <thead><tr>
                <th scope="col">"Rule"</th><th scope="col">"Where"</th><th scope="col" class="hide-sm">"Reason"</th>
                <th scope="col" class="num hide-sm">"Events held back"</th><th scope="col">"Until (UTC)"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(list.get(), 6, "No rule is muted. A rule is muted from an event of an incident.", move |m| {
                    let row = m.clone();
                    let label = format!("End the mute of {}", m.title);
                    view! {
                        <tr>
                            <td class="desc"><strong>{m.title}</strong><div class="muted small">{m.source_name}</div></td>
                            <td class="desc">{m.host.unwrap_or_else(|| "Every host".into())}</td>
                            <td class="desc hide-sm pre-wrap">{m.reason}<div class="muted small">{m.creator_name}</div></td>
                            <td class="num hide-sm">{thousands(m.hits)}</td>
                            <td class="nowrap">{short_time(&m.until)}</td>
                            <td class="right">{can_write.then(|| view! {
                                <button type="button" class="ghost small" aria-label=label
                                    on:click=move |_| { target.set(Some(row.clone())); ending.set(true); }>"End now"</button>
                            })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=ending title="End this mute?" confirm="End mute" on_confirm=end>
            <p>{move || target.get().map(|m| m.title)}" opens incidents again from now on."</p>
        </ConfirmDialog>
    }
}
