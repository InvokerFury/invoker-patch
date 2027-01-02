//! PCI DSS and ISO/IEC 27001: what was judged about each control, the
//! evidence for it, and what is missing.

use std::collections::BTreeSet;

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use leptos_router::hooks::use_params_map;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, FilterCheck, FilterDropdown, Icon,
    PageHeader, Pager, SearchInput, ago, badge, capital, error_box, humanize, loading_block,
    options, severity_badge, table_rows, thousands, use_toasts,
};
use crate::pages::risks::RiskList;
use crate::pages::settings::read_base64;
use crate::time::{heading, short_time};
use crate::types::{
    ControlChange, ControlDetail, ControlEvidence, ControlFinding, ControlLink, ControlOwner,
    ControlState, FrameworkOverview, Judgement, Page,
};

const PAGE: i64 = 25;
pub(super) const FRAMEWORKS: [(&str, &str); 2] = [
    ("pci_dss", "PCI DSS 4.0.1"),
    ("iso_27001", "ISO/IEC 27001:2022"),
];

const STATUSES: &[(&str, &str)] = &[
    ("implemented", "Implemented"),
    ("partial", "Partially implemented"),
    ("not_implemented", "Not implemented"),
    ("not_applicable", "Not applicable"),
    ("needs_review", "Needs review"),
    ("not_assessed", "Not assessed"),
];

const KINDS: &[(&str, &str)] = &[
    ("organizational", "From the organization"),
    ("technical", "From a system"),
    ("external", "From an outside assessor"),
];

pub(super) fn name(list: &[(&str, &'static str)], key: &str) -> String {
    let found = list.iter().find(|(k, _)| *k == key);
    found.map_or_else(|| humanize(key), |(_, l)| (*l).to_owned())
}

fn status_badge(status: &str) -> AnyView {
    let class = match status {
        "implemented" => "badge ok",
        "partial" | "needs_review" => "badge warn",
        "not_implemented" => "badge bad",
        _ => "badge",
    };
    badge(class, name(STATUSES, status))
}

pub(super) fn control_href(framework: &str, control: &str) -> String {
    format!("/frameworks/{}/{}", api::enc(framework), api::enc(control))
}

/// Shown on every page: figures here are the user's own judgement.
fn not_a_certificate() -> AnyView {
    view! {
        <p class="lead">"This is your own assessment with evidence, not a certification. Whether you meet a standard is decided by a qualified assessor, with the text of the standard. The descriptions of controls are ours."</p>
    }
    .into_any()
}

#[component]
pub(super) fn Tabs() -> impl IntoView {
    view! {
        <nav class="tabs" aria-label="Frameworks">
            <A href="/frameworks" attr:class="tab">"Frameworks"</A>
            <A href="/evidence" attr:class="tab">"Evidence"</A>
            <A href="/findings" attr:class="tab">"Findings"</A>
            <A href="/risks" attr:class="tab">"Risks"</A>
        </nav>
    }
}

/// These pages cover all hosts, so they are not for users limited to some.
pub(super) fn refused() -> AnyView {
    view! {
        <EmptyState icon="shield-check" title="Not available for your account"
            text="Your account is limited to host groups, and an assessment covers the whole organization."/>
    }
    .into_any()
}

#[component]
pub fn FrameworksPage() -> impl IntoView {
    if use_session().limited() {
        return refused();
    }
    let all = LocalResource::new(|| async {
        api::get::<Vec<FrameworkOverview>>("/compliance/frameworks").await
    });
    let card = |f: FrameworkOverview| {
        let parts = [
            ("implemented", f.implemented),
            ("partial", f.partial),
            ("not_implemented", f.not_implemented),
            ("needs_review", f.needs_review),
            ("not_applicable", f.not_applicable),
            ("not_assessed", f.not_assessed),
        ];
        let applies = f.controls - f.not_applicable;
        let link = format!("/frameworks/{}", f.id);
        let watch = [
            (f.overdue_reviews, "with an overdue review"),
            (
                f.without_valid_evidence,
                "whose evidence has all expired or was rejected",
            ),
            (f.evidence_ending, "with evidence that ends within 30 days"),
        ];
        view! {
            <section class="card">
                <div class="card-head"><h2>{name(&FRAMEWORKS, &f.id)}</h2>
                    <A href=link.clone() attr:class="more">"All controls"</A></div>
                {match f.ready_percent {
                    None => view! { <p class="muted">{format!("None of the {} controls is assessed yet.", f.controls)}</p> }.into_any(),
                    Some(p) => view! {
                        <p><strong class="tnum">{format!("{p:.1}%")}</strong>{format!(" implemented: {} of {} controls that apply", f.implemented, applies)}</p>
                        <div class="bar tone-ok" aria-hidden="true"><span style:width=format!("{p:.1}%")></span></div>
                    }.into_any(),
                }}
                <table aria-label=format!("Controls of {} by status", name(&FRAMEWORKS, &f.id))><tbody>
                    {parts.into_iter().map(|(s, n)| view! {
                        <tr><td>{status_badge(s)}</td><td class="num"><a href=format!("{link}?status={s}")>{n}</a></td></tr>
                    }).collect_view()}
                </tbody></table>
                <ul class="plain">
                    {watch.into_iter().filter(|(n, _)| *n > 0).map(|(n, what)| view! {
                        <li>{format!("{n} control{} {what}", if n == 1 { "" } else { "s" })}</li>
                    }).collect_view()}
                    {(f.open_findings > 0).then(|| view! {
                        <li><A href="/findings">{format!("{} open finding{}", f.open_findings, if f.open_findings == 1 { "" } else { "s" })}</A></li>
                    })}
                </ul>
            </section>
        }
    };
    view! {
        <PageHeader title="PCI DSS and ISO 27001" subtitle="What applies to you, how you meet it, and what shows it."/>
        <Tabs/>
        {not_a_certificate()}
        {move || match all.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(l)) => view! { <div class="grid">{l.into_iter().map(card).collect_view()}</div> }.into_any(),
        }}
    }
    .into_any()
}

#[component]
pub fn FrameworkPage() -> impl IntoView {
    if use_session().limited() {
        return refused();
    }
    let params = use_params_map();
    let id = Memo::new(move |_| params.with(|p| p.get("framework").unwrap_or_default()));
    let search = RwSignal::new(String::new());
    let query = leptos_router::hooks::use_query_map();
    let status = RwSignal::new(query.with_untracked(|q| q.get("status").unwrap_or_default()));
    let since = RwSignal::new(String::new());
    let list = LocalResource::new(move || {
        let url = format!("/compliance/frameworks/{}/controls", api::enc(&id.get()));
        async move { api::get::<Vec<ControlState>>(&url).await }
    });
    let changes = LocalResource::new(move || {
        let (f, day) = (id.get(), since.get());
        async move {
            if day.is_empty() {
                return Ok(vec![]);
            }
            let url = format!(
                "/compliance/frameworks/{}/changes?since={}",
                api::enc(&f),
                api::enc(&day)
            );
            api::get::<Vec<ControlChange>>(&url).await
        }
    });
    let mut choices = vec![("", "All statuses")];
    choices.extend(STATUSES);
    let choices = options(&choices);
    let shown = move || {
        let text = search.get().trim().to_lowercase();
        let status = status.get();
        list.get().map(|r| {
            r.map(|l| {
                l.into_iter()
                    .filter(|c| status.is_empty() || c.counts_as == status)
                    .filter(|c| {
                        c.number.to_lowercase().starts_with(&text)
                            || c.title.to_lowercase().contains(&text)
                    })
                    .collect::<Vec<_>>()
            })
        })
    };
    let title = Signal::derive(move || name(&FRAMEWORKS, &id.get()));
    let report = move |format: &str| format!("/api/v1/reports/{}?format={format}", id.get());
    view! {
        <a class="back" href="/frameworks"><Icon name="chevron-left" class="icon sm"/>"Frameworks"</a>
        <PageHeader title=title>
            <a class="button" href=move || report("csv") download=""><Icon name="download" class="icon sm"/>"CSV"</a>
            <a class="button" href=move || report("pdf") download=""><Icon name="download" class="icon sm"/>"PDF"</a>
        </PageHeader>
        {not_a_certificate()}
        <div class="filters">
            <SearchInput value=search placeholder="Number or word"/>
            <FilterDropdown label="Status" value=status options=choices/>
            <label>"Compare with the end of (UTC)"
                <input type="date" prop:value=move || since.get() on:change=move |e| since.set(event_target_value(&e))/></label>
        </div>
        <Show when=move || !since.with(String::is_empty)>
            <section class="card">
                <div class="card-head"><h2>{move || format!("Judged differently on {}", since.get())}</h2></div>
                {move || match changes.get() {
                    None => loading_block(),
                    Some(Err(e)) => error_box(&e),
                    Some(Ok(l)) if l.is_empty() => view! { <p class="muted">"Every control was judged as it is now."</p> }.into_any(),
                    Some(Ok(l)) => view! {
                        <table aria-label="Changes"><thead><tr><th scope="col">"Control"</th><th scope="col">"Then"</th><th scope="col">"Now"</th></tr></thead>
                            <tbody>{l.into_iter().map(|c| view! {
                                <tr><td><A href=control_href(&id.get_untracked(), &c.control)>{c.control.clone()}</A></td>
                                    <td>{status_badge(&c.before)}</td><td>{status_badge(&c.now)}</td></tr>
                            }).collect_view()}</tbody></table>
                    }.into_any(),
                }}
            </section>
        </Show>
        <DataTable label="Controls">
            <thead><tr>
                <th scope="col">"Control"</th><th scope="col">"Status"</th>
                <th scope="col" class="num">"Valid evidence"</th><th scope="col" class="num hide-sm">"Open findings"</th>
                <th scope="col" class="hide-md">"Owner"</th><th scope="col" class="hide-md">"Next review"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(shown(), 6, "No control matches.", |c| {
                    let j = c.judgement.clone();
                    view! {
                        <tr>
                            <td class="desc"><A href=control_href(&id.get_untracked(), &c.number)>{c.number.clone()}</A>
                                <div class="small">{c.title.clone()}</div></td>
                            <td>{status_badge(&c.counts_as)}{c.because.clone().map(|b| view! { <div class="muted small">{capital(&b)}</div> })}</td>
                            <td class="num">{c.evidence.valid}{(c.evidence.expired > 0).then(|| view! { <div class="muted small">{format!("{} expired", c.evidence.expired)}</div> })}</td>
                            <td class="num hide-sm">{c.open_findings}</td>
                            <td class="hide-md">{j.as_ref().and_then(|j| j.owner_name.clone())}</td>
                            <td class="hide-md nowrap">{j.and_then(|j| j.review_on)}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
    }
    .into_any()
}

#[component]
pub fn ControlPage() -> impl IntoView {
    let session = use_session();
    if session.limited() {
        return refused();
    }
    let can_write = session.can("frameworks.write");
    let toasts = use_toasts();
    let params = use_params_map();
    let id = Memo::new(move |_| {
        params.with(|p| {
            (
                p.get("framework").unwrap_or_default(),
                p.get("control").unwrap_or_default(),
            )
        })
    });
    let url = move || {
        let (f, c) = id.get();
        format!(
            "/compliance/frameworks/{}/controls/{}",
            api::enc(&f),
            api::enc(&c)
        )
    };
    let reload = RwSignal::new(0u32);
    let detail = LocalResource::new(move || {
        reload.track();
        let url = url();
        async move { api::get::<ControlDetail>(&url).await }
    });
    let judging = RwSignal::new(false);
    let adding = RwSignal::new(false);
    let approving = RwSignal::new(false);
    Effect::new(move || {
        id.track();
        judging.set(false);
        adding.set(false);
        approving.set(false);
    });
    let changed = Callback::new(move |()| reload.update(|n| *n += 1));
    let current = move || match detail.get() {
        Some(Ok(d)) => d.state.judgement,
        _ => None,
    };
    let approve = move |()| {
        let url = format!("{}/approve", url());
        // What is on the page now, not what somebody wrote since.
        let Some(seen) = untrack(current).map(|j| j.judged_at) else {
            return;
        };
        spawn_local(async move {
            match api::post::<Value, _>(&url, &json!({ "judged_at": seen })).await {
                Ok(_) => toasts.ok("Agreed."),
                Err(e) => toasts.error(e.message),
            }
            changed.run(());
        });
    };
    let title = Signal::derive(move || {
        let (f, c) = id.get();
        format!("{} · {c}", name(&FRAMEWORKS, &f))
    });
    view! {
        <a class="back" href=move || format!("/frameworks/{}", id.get().0)><Icon name="chevron-left" class="icon sm"/>"All controls"</a>
        <PageHeader title=title>
            <Show when=move || can_write && matches!(detail.get(), Some(Ok(_)))>
                <button type="button" on:click=move |_| judging.set(true)>"Assess"</button>
            </Show>
        </PageHeader>
        {move || match detail.get() {
            None => loading_block(),
            Some(Err(e)) if e.status == 404 => view! { <EmptyState icon="alert" title="This control does not exist"/> }.into_any(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(d)) => {
                let s = d.state;
                let collects = (!s.collectors.is_empty()).then(|| {
                    s.collectors.iter().map(|c| humanize(c).to_lowercase()).collect::<Vec<_>>().join(", ")
                });
                view! {
                    <p class="lead">{s.title.clone()}</p>
                    {d.may_approve.then(|| view! {
                        <div class="notice warn">"Somebody judged that this control does not apply. It counts once a second person agrees. "
                            <button type="button" class="small" on:click=move |_| approving.set(true)>"Agree"</button></div>
                    })}
                    <div class="grid">
                        <section class="card">
                            <div class="card-head"><h2>"Assessment"</h2>{status_badge(&s.counts_as)}</div>
                            {s.because.clone().map(|b| view! { <p class="muted">{format!("Needs review: {b}.")}</p> })}
                            {match s.judgement {
                                None => view! { <p class="muted">"Nobody has assessed this control yet."</p> }.into_any(),
                                Some(j) => {
                                    let or = |v: Option<String>| v.unwrap_or_else(|| "—".into());
                                    view! {
                                        <dl>
                                            <dt>"Judged as"</dt><dd>{name(STATUSES, &j.status)}</dd>
                                            <dt>{if j.status == "not_applicable" { "Why not" } else { "How it is met" }}</dt><dd class="pre-wrap">{or(Some(j.statement).filter(|t| !t.is_empty()))}</dd>
                                            <dt>"Plan"</dt><dd class="pre-wrap">{or(Some(j.plan).filter(|t| !t.is_empty()))}</dd>
                                            <dt>"Owner"</dt><dd>{or(j.owner_name)}</dd>
                                            <dt>"Last tested"</dt><dd>{or(j.tested_on)}</dd>
                                            <dt>"Next review"</dt><dd>{or(j.review_on)}</dd>
                                            <dt>"Judged by"</dt><dd>{format!("{}, {}", j.judge_name, short_time(&j.judged_at))}</dd>
                                            {j.approver_name.map(|a| view! { <dt>"Agreed by"</dt><dd>{a}</dd> })}
                                        </dl>
                                    }.into_any()
                                }
                            }}
                        </section>
                        <section class="card">
                            <div class="card-head"><h2>"History"</h2></div>
                            {if d.history.is_empty() {
                                view! { <p class="muted">"No judgement yet."</p> }.into_any()
                            } else {
                                view! {
                                    <table aria-label="Earlier judgements"><tbody>{d.history.into_iter().map(|h| view! {
                                        <tr><td class="nowrap muted small">{short_time(&h.at)}</td>
                                            <td>{status_badge(&h.status)}
                                                <div class="pre-wrap small">{h.statement}</div>
                                                <div class="muted small">{if h.approved { format!("{} agreed", h.actor_name) } else { h.actor_name }}</div></td></tr>
                                    }).collect_view()}</tbody></table>
                                }.into_any()
                            }}
                        </section>
                    </div>
                    <div class="card-head section-title"><h2>"Evidence"</h2>
                        {can_write.then(|| view! { <button type="button" class="ghost small" on:click=move |_| adding.set(true)>"Add evidence"</button> })}</div>
                    <p class="muted small">{match collects {
                        Some(c) => format!("Invoker collects evidence for this control by itself every week, when it has data about: {c}. A person decides whether that is enough."),
                        None => "Invoker has no data about this control. Evidence has to come from you.".to_owned(),
                    }}</p>
                }.into_any()
            }
        }}
        <Show when=move || matches!(detail.get(), Some(Ok(_)))>
            <EvidenceTable control=Signal::derive(move || Some(id.get())) state=RwSignal::new(String::new()) reload=reload/>
            <Findings control=Signal::derive(move || Some(id.get())) reload=reload/>
            <RiskList control=Signal::derive(move || Some(id.get())) all=None/>
        </Show>
        <DetailPanel open=judging title=Signal::derive(move || format!("Assess {}", id.get().1))>
            {move || view! {
                <JudgeForm url=url() before=untrack(current) on_saved=move |()| {
                    judging.set(false);
                    toasts.ok("Saved.");
                    changed.run(());
                }/>
            }}
        </DetailPanel>
        <DetailPanel open=adding title="Add evidence">
            {move || {
                let (framework, control) = id.get();
                view! {
                    <EvidenceForm first=Some(ControlLink { framework, control }) on_saved=move |()| {
                        adding.set(false);
                        toasts.ok("Evidence added.");
                        changed.run(());
                    }/>
                }
            }}
        </DetailPanel>
        <ConfirmDialog open=approving title="Agree that this control does not apply?" confirm="Agree" on_confirm=approve>
            <p>"Your name is kept with the reason. Another reason or date has to be agreed to again."</p>
        </ConfirmDialog>
    }
    .into_any()
}

/// A select over the people who can own something.
#[component]
pub(super) fn OwnerSelect(
    value: RwSignal<String>,
    before: Option<(String, String)>,
) -> impl IntoView {
    let people = LocalResource::new(|| async {
        api::get::<Vec<ControlOwner>>("/compliance/owners")
            .await
            .unwrap_or_default()
    });
    let choices = Signal::derive(move || {
        let mut o = options(&[("", "Nobody")]);
        o.extend(
            people
                .get()
                .unwrap_or_default()
                .into_iter()
                .map(|p| (p.id, p.name)),
        );
        // Somebody who has left stays until another is chosen.
        if let Some(b) = &before
            && o.iter().all(|(id, _)| *id != b.0)
        {
            o.push(b.clone());
        }
        o
    });
    view! { <label>"Owner"<FilterDropdown label="Owner" value=value options=choices/></label> }
}

/// An empty field is no value.
pub(super) fn some(s: RwSignal<String>) -> Option<String> {
    Some(s.get_untracked().trim().to_owned()).filter(|s| !s.is_empty())
}

#[component]
fn JudgeForm(
    url: String,
    before: Option<Judgement>,
    #[prop(into)] on_saved: Callback<()>,
) -> impl IntoView {
    let was = before.clone();
    let text = |f: fn(&Judgement) -> Option<String>| {
        RwSignal::new(was.as_ref().and_then(f).unwrap_or_default())
    };
    let status = text(|j| Some(j.status.clone()));
    let statement = text(|j| Some(j.statement.clone()));
    let plan = text(|j| Some(j.plan.clone()));
    let owner = text(|j| j.owner_id.clone());
    let tested = text(|j| j.tested_on.clone());
    let review = text(|j| j.review_on.clone());
    let owned = before.and_then(|j| j.owner_id.zip(j.owner_name));
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        let body = json!({
            "status": status.get_untracked(), "statement": statement.get_untracked(), "plan": plan.get_untracked(),
            "owner_id": some(owner), "tested_on": some(tested), "review_on": some(review),
        });
        let url = url.clone();
        spawn_local(async move {
            let r = api::send::<Value, _>("PUT", &url, Some(&body)).await;
            busy.set(false);
            match r {
                Ok(_) => on_saved.run(()),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        <form class="form-grid" on:submit=submit>
            <label>"Status"
                <select required on:change=move |e| status.set(event_target_value(&e))>
                    <option value="" selected=move || status.with(String::is_empty)>"Choose"</option>
                    {STATUSES.iter().map(|(k, l)| view! { <option value=*k selected=move || status.get() == *k>{*l}</option> }).collect_view()}
                </select></label>
            {move || match status.get().as_str() {
                "implemented" => Some("Needs valid evidence. When the evidence ends or the review is overdue, the control counts as \"needs review\"."),
                "not_applicable" => Some("Needs a reason, and a second person who agrees."),
                _ => None,
            }.map(|t| view! { <p class="muted small">{t}</p> })}
            <label>{move || if status.get() == "not_applicable" { "Why does it not apply?" } else { "How is it met?" }}
                <textarea rows="4" maxlength="4000" required=move || matches!(status.get().as_str(), "implemented" | "not_applicable")
                    prop:value=move || statement.get() on:input=move |e| statement.set(event_target_value(&e))></textarea></label>
            <label>"What is left to do? (optional)"
                <textarea rows="3" maxlength="4000" prop:value=move || plan.get() on:input=move |e| plan.set(event_target_value(&e))></textarea></label>
            <OwnerSelect value=owner before=owned/>
            <label>"Last tested (optional)"<input type="date" prop:value=move || tested.get() on:change=move |e| tested.set(event_target_value(&e))/></label>
            <label>"Next review (optional)"<input type="date" prop:value=move || review.get() on:change=move |e| review.set(event_target_value(&e))/></label>
            <p class="muted small">"Never write card numbers or passwords here."</p>
            <div><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}

// ---------------------------------------------------------------- evidence

/// Choose controls of all frameworks.
#[component]
pub(super) fn ControlPicker(chosen: RwSignal<BTreeSet<ControlLink>>) -> impl IntoView {
    let search = RwSignal::new(String::new());
    let all = LocalResource::new(|| async {
        let mut out = vec![];
        for (f, label) in FRAMEWORKS {
            let url = format!("/compliance/frameworks/{f}/controls");
            for c in api::get::<Vec<ControlState>>(&url).await? {
                out.push((f, label, c.number, c.title));
            }
        }
        Ok::<_, api::ApiError>(out)
    });
    view! {
        <fieldset class="one">
            <legend>{move || format!("Controls it is for ({} chosen)", chosen.with(BTreeSet::len))}</legend>
            <SearchInput value=search placeholder="Number or word"/>
            <div class="pick">
                {move || match all.get() {
                    None => loading_block(),
                    Some(Err(e)) => error_box(&e),
                    Some(Ok(l)) => {
                        let text = search.get().trim().to_lowercase();
                        l.into_iter().filter(|(_, _, n, t)| {
                            n.to_lowercase().starts_with(&text) || t.to_lowercase().contains(&text)
                        }).map(|(f, label, number, title)| {
                            let link = ControlLink { framework: f.into(), control: number.clone() };
                            let own = link.clone();
                            view! {
                                <label class="check"><input type="checkbox" prop:checked=move || chosen.with(|c| c.contains(&own))
                                    on:change=move |e| {
                                        let on = event_target_checked(&e);
                                        chosen.update(|c| { if on { c.insert(link.clone()); } else { c.remove(&link); } });
                                    }/><span>{format!("{label}, {number}: {title}")}</span></label>
                            }
                        }).collect_view().into_any()
                    }
                }}
            </div>
        </fieldset>
    }
}

#[component]
fn EvidenceForm(first: Option<ControlLink>, #[prop(into)] on_saved: Callback<()>) -> impl IntoView {
    let title = RwSignal::new(String::new());
    let kind = RwSignal::new("organizational".to_owned());
    let note = RwSignal::new(String::new());
    let link = RwSignal::new(String::new());
    let until = RwSignal::new(String::new());
    let restricted = RwSignal::new(false);
    let file_name = RwSignal::new(None::<String>);
    let file = RwSignal::new(None::<String>);
    let picks = StoredValue::new(0u32);
    let chosen = RwSignal::new(first.into_iter().collect::<BTreeSet<_>>());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let pick = move |ev: leptos::ev::Event| {
        err.set(None);
        file.set(None);
        file_name.set(None);
        picks.update_value(|n| *n += 1);
        let input = event_target::<web_sys::HtmlInputElement>(&ev);
        if let Some(f) = input.files().and_then(|f| f.get(0)) {
            if f.size() > 10.0 * 1024.0 * 1024.0 || f.size() < 1.0 {
                err.set(Some("The file must have 1 byte to 10 MB.".into()));
                input.set_value("");
            } else {
                file_name.set(Some(f.name()));
                // A file that is still being read must not replace this one.
                let n = picks.get_value();
                read_base64(&f, move |b| {
                    if picks.try_get_value() == Some(n) {
                        file.set(Some(b));
                    }
                });
            }
        }
    };
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let picked = file_name.get_untracked();
        let content = file.get_untracked();
        if picked.is_some() && content.is_none() {
            err.set(Some("The file is still being read. Try again.".into()));
            return;
        }
        busy.set(true);
        err.set(None);
        let body = json!({
            "title": title.get_untracked(), "kind": kind.get_untracked(), "note": note.get_untracked(),
            "link": some(link), "expires_on": until.get_untracked(), "restricted": restricted.get_untracked(),
            "file": picked.zip(content).map(|(name, base64)| json!({ "name": name, "base64": base64 })),
            "controls": chosen.get_untracked(),
        });
        spawn_local(async move {
            let r = api::post::<ControlEvidence, _>("/compliance/evidence", &body).await;
            busy.set(false);
            match r {
                Ok(_) => on_saved.run(()),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        <form class="form-grid" on:submit=submit>
            <label>"Title"<input required maxlength="200" placeholder="Security policy 2027" prop:value=move || title.get()
                on:input=move |e| title.set(event_target_value(&e))/></label>
            <label>"Where it comes from"<FilterDropdown label="Where it comes from" value=kind options=options(KINDS)/></label>
            <label>"What does it show?"
                <textarea rows="3" maxlength="4000" prop:value=move || note.get() on:input=move |e| note.set(event_target_value(&e))></textarea></label>
            <label>"Link to the original (optional)"<input type="url" maxlength="1000" placeholder="https://" prop:value=move || link.get()
                on:input=move |e| link.set(event_target_value(&e))/></label>
            <label>"File (optional, at most 10 MB): PDF, picture, office document, ZIP or text"<input type="file" accept=".pdf,.png,.jpg,.jpeg,.docx,.xlsx,.pptx,.odt,.ods,.odp,.zip,.txt,.csv,.log,.json,.xml,.md,.yaml,.yml" on:change=pick/></label>
            <label>"Valid until"<input type="date" required prop:value=move || until.get() on:change=move |e| until.set(event_target_value(&e))/></label>
            <FilterCheck label="Only for people who manage frameworks" value=restricted/>
            <ControlPicker chosen=chosen/>
            <p class="muted small">"The content cannot be changed later. Remove card numbers and passwords from files first: Invoker does not look into them."</p>
            <div><button type="submit" disabled=move || busy.get() || chosen.with(BTreeSet::is_empty)>"Add"</button></div>
        </form>
    }
}

fn evidence_state(e: &ControlEvidence) -> AnyView {
    match (e.expired, e.review.as_deref()) {
        (true, _) => badge("badge warn", "Expired"),
        (_, Some("rejected")) => badge("badge bad", "Rejected"),
        (_, Some(_)) => badge("badge ok", "Accepted"),
        _ => badge("badge", "Not reviewed"),
    }
}

/// Evidence, of one control or all, with a panel for each piece.
#[component]
fn EvidenceTable(
    #[prop(into)] control: Signal<Option<(String, String)>>,
    state: RwSignal<String>,
    reload: RwSignal<u32>,
) -> impl IntoView {
    let offset = RwSignal::new(0i64);
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!(
            "/compliance/evidence?limit={PAGE}&offset={}&state={}",
            offset.get(),
            api::enc(&state.get())
        );
        if let Some((f, c)) = control.get() {
            url.push_str(&format!(
                "&framework={}&control={}",
                api::enc(&f),
                api::enc(&c)
            ));
        }
        async move { api::get::<Page<ControlEvidence>>(&url).await }
    });
    Effect::new(move || {
        state.track();
        control.track();
        offset.set(0);
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    let open = RwSignal::new(false);
    let chosen = RwSignal::new(None::<ControlEvidence>);
    let title = Signal::derive(move || chosen.get().map(|e| e.title).unwrap_or_default());
    let changed = Callback::new(move |e: Option<ControlEvidence>| {
        if e.is_none() {
            open.set(false);
        }
        chosen.set(e);
        reload.update(|n| *n += 1);
    });
    view! {
        <DataTable label="Evidence" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Evidence"</th><th scope="col" class="hide-sm">"From"</th><th scope="col">"State"</th>
                <th scope="col" class="hide-sm">"Collected"</th><th scope="col">"Valid until"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(list.get().map(|r| r.map(|p| p.items)), 5, "No evidence.", move |e| {
                    let row = e.clone();
                    view! {
                        <tr>
                            <td class="desc"><button type="button" class="link title" on:click=move |_| { chosen.set(Some(row.clone())); open.set(true); }>{e.title.clone()}</button>
                                <div class="muted small">{e.file_name.clone()}{e.restricted.then_some(" Restricted")}</div></td>
                            <td class="hide-sm">{name(KINDS, &e.kind)}<div class="muted small">{e.creator_name.clone()}</div></td>
                            <td>{evidence_state(&e)}</td>
                            <td class="hide-sm">{ago(Some(&e.collected_at))}</td>
                            <td class="nowrap">{e.expires_on.clone()}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=open title=title>
            {move || chosen.get().map(|e| view! {
                <EvidencePanel e=e on_changed=changed/>
            })}
        </DetailPanel>
    }
}

#[component]
fn EvidencePanel(
    e: ControlEvidence,
    #[prop(into)] on_changed: Callback<Option<ControlEvidence>>,
) -> impl IntoView {
    let can_write = use_session().can("frameworks.write");
    let toasts = use_toasts();
    let path = StoredValue::new(format!("/compliance/evidence/{}", api::enc(&e.id)));
    let busy = RwSignal::new(false);
    let checked = RwSignal::new(None::<bool>);
    let deleting = RwSignal::new(false);
    let editing = RwSignal::new(false);
    let links = RwSignal::new(e.controls.iter().cloned().collect::<BTreeSet<_>>());
    let send = move |method: &'static str, sub: &'static str, body: Value| {
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        spawn_local(async move {
            let url = format!("{}{sub}", path.get_value());
            match api::send::<ControlEvidence, _>(method, &url, Some(&body)).await {
                Ok(e) => {
                    toasts.ok("Saved.");
                    on_changed.run(Some(e));
                }
                Err(e) => toasts.error(e.message),
            }
            busy.set(false);
        });
    };
    let check = move |_| {
        spawn_local(async move {
            match api::get::<Value>(&format!("{}/check", path.get_value())).await {
                Ok(v) => checked.set(v["intact"].as_bool()),
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let delete = move |()| {
        spawn_local(async move {
            match api::delete(&path.get_value()).await {
                Ok(()) => {
                    toasts.ok("Deleted.");
                    on_changed.run(None);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let file = format!("/api/v1/compliance/evidence/{}/file", api::enc(&e.id));
    let reviewed = e.review.clone().zip(e.reviewer_name.clone());
    view! {
        <p>{evidence_state(&e)}{e.restricted.then(|| view! { " "{badge("badge", "Restricted")} })}</p>
        {(!e.note.is_empty()).then(|| view! { <p class="pre-wrap">{e.note.clone()}</p> })}
        {e.facts.clone().map(|f| view! {
            <table aria-label="Figures"><tbody>{f.into_iter().map(|f| view! {
                <tr><td>{f.label}</td><td class="num">{f.value}</td></tr>
            }).collect_view()}</tbody></table>
        })}
        <dl>
            <dt>"From"</dt><dd>{format!("{}, {}", name(KINDS, &e.kind), e.creator_name)}</dd>
            <dt>{heading("Collected")}</dt><dd>{short_time(&e.collected_at)}</dd>
            <dt>"Valid until"</dt><dd>{e.expires_on.clone()}</dd>
            {reviewed.map(|(r, by)| view! { <dt>"Review"</dt><dd>{format!("{} by {by}", capital(&r))}</dd> })}
            {e.link.clone().map(|l| view! { <dt>"Original"</dt><dd><a href=l.clone() target="_blank" rel="noopener noreferrer">{l.clone()}</a></dd> })}
            {e.file_name.clone().map(|n| view! { <dt>"File"</dt><dd><a href=file download="">{n}</a>
                <span class="muted small">{format!(" {} KB", thousands((e.file_bytes.unwrap_or(0) + 1023) / 1024))}</span></dd> })}
            <dt>"SHA-256"</dt><dd><code class="small">{e.digest.clone()}</code>
                <div>{move || match checked.get() {
                    None => view! { <button type="button" class="ghost small" on:click=check>"Check that nothing changed"</button> }.into_any(),
                    Some(true) => badge("badge ok", "Unchanged"),
                    Some(false) => badge("badge bad", "Changed after it was stored"),
                }}</div></dd>
        </dl>
        <h3 class="section-title">"Controls"</h3>
        <ul class="plain">{e.controls.iter().map(|l| view! {
            <li><A href=control_href(&l.framework, &l.control)>{format!("{}, {}", name(&FRAMEWORKS, &l.framework), l.control)}</A></li>
        }).collect_view()}</ul>
        {can_write.then(|| view! {
            <Show when=move || editing.get() fallback=move || view! {
                <div class="page-actions">
                    <button type="button" class="ghost small" disabled=move || busy.get() on:click=move |_| send("POST", "/review", json!({ "review": "accepted" }))>"Accept"</button>
                    <button type="button" class="ghost small" disabled=move || busy.get() on:click=move |_| send("POST", "/review", json!({ "review": "rejected" }))>"Reject"</button>
                    <button type="button" class="ghost small" on:click=move |_| editing.set(true)>"Change controls"</button>
                    <button type="button" class="ghost small danger" on:click=move |_| deleting.set(true)>"Delete"</button>
                </div>
            }>
                <ControlPicker chosen=links/>
                <div class="page-actions">
                    <button type="button" class="small" disabled=move || busy.get() || links.with(BTreeSet::is_empty)
                        on:click=move |_| send("PUT", "", json!({ "controls": links.get_untracked() }))>"Save controls"</button>
                </div>
            </Show>
        })}
        <ConfirmDialog open=deleting title="Delete this evidence?" confirm="Delete" danger=true on_confirm=delete>
            <p>"Controls that rest on it alone will need a review. The title and SHA-256 stay in the audit log."</p>
        </ConfirmDialog>
    }
}

#[component]
pub fn EvidencePage() -> impl IntoView {
    let session = use_session();
    if session.limited() {
        return refused();
    }
    let can_write = session.can("frameworks.write");
    let toasts = use_toasts();
    let reload = RwSignal::new(0u32);
    let state = RwSignal::new(String::new());
    let adding = RwSignal::new(false);
    let busy = RwSignal::new(false);
    let collect = move |_| {
        busy.set(true);
        spawn_local(async move {
            match api::post::<Value, _>("/compliance/evidence/collect", &json!({})).await {
                Ok(v) if v["stored"] == 0 => {
                    toasts.ok("Nothing new. Each kind of data is collected at most once an hour.");
                }
                Ok(v) => toasts.ok(format!("{} pieces of evidence collected.", v["stored"])),
                Err(e) => toasts.error(e.message),
            }
            busy.set(false);
            reload.update(|n| *n += 1);
        });
    };
    let states = options(&[
        ("", "All evidence"),
        ("valid", "Valid"),
        ("unreviewed", "Not reviewed"),
        ("ending", "Ends within 30 days"),
        ("expired", "Expired"),
        ("rejected", "Rejected"),
    ]);
    view! {
        <PageHeader title="Evidence" subtitle="What shows that controls are met. One piece can be for several controls and frameworks.">
            {can_write.then(|| view! {
                <button type="button" class="ghost" disabled=move || busy.get() on:click=collect>"Collect now"</button>
                <button type="button" on:click=move |_| adding.set(true)>"Add evidence"</button>
            })}
        </PageHeader>
        <Tabs/>
        <p class="lead">"Invoker collects figures from its own data every week. Evidence never decides that a control is met: a person does."</p>
        <div class="filters"><FilterDropdown label="State" value=state options=states/></div>
        <EvidenceTable control=Signal::derive(|| None) state=state reload=reload/>
        <DetailPanel open=adding title="Add evidence">
            <EvidenceForm first=None on_saved=move |()| {
                adding.set(false);
                toasts.ok("Evidence added.");
                reload.update(|n| *n += 1);
            }/>
        </DetailPanel>
    }
    .into_any()
}

// ---------------------------------------------------------------- findings

#[component]
fn Findings(
    #[prop(into)] control: Signal<Option<(String, String)>>,
    reload: RwSignal<u32>,
) -> impl IntoView {
    let can_write = use_session().can("frameworks.write");
    let toasts = use_toasts();
    let resolved = RwSignal::new(false);
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/compliance/findings?resolved={}", resolved.get());
        if let Some((f, c)) = control.get() {
            url.push_str(&format!(
                "&framework={}&control={}",
                api::enc(&f),
                api::enc(&c)
            ));
        }
        async move { api::get::<Vec<ControlFinding>>(&url).await }
    });
    let open = RwSignal::new(false);
    let chosen = RwSignal::new(None::<ControlFinding>);
    let title = Signal::derive(move || match chosen.get() {
        Some(f) => f.title,
        None => "Add finding".to_owned(),
    });
    let one = move || control.with(Option::is_some);
    view! {
        <div class="card-head section-title"><h2>"Findings"</h2>
            <FilterCheck label="Show resolved" value=resolved/>
            <Show when=move || can_write && one()>
                <button type="button" class="ghost small" on:click=move |_| { chosen.set(None); open.set(true); }>"Add finding"</button>
            </Show></div>
        <DataTable label="Findings">
            <thead><tr>
                <th scope="col">"Finding"</th><th scope="col">"Severity"</th><th scope="col" class="hide-sm">"Owner"</th><th scope="col">"Due"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(list.get(), 4, "No finding.", move |f| {
                    let row = f.clone();
                    view! {
                        <tr>
                            <td class="desc"><button type="button" class="link title" on:click=move |_| { chosen.set(Some(row.clone())); open.set(true); }>{f.title.clone()}</button>
                                <div class="muted small">{format!("{}, {}", name(&FRAMEWORKS, &f.framework), f.control)}</div></td>
                            <td>{severity_badge(Some(&f.severity))}</td>
                            <td class="hide-sm">{f.owner_name.clone()}</td>
                            <td class="nowrap">{if f.resolved_at.is_some() { badge("badge ok", "Resolved") } else {
                                let due = f.due_on.clone().unwrap_or_else(|| "—".into());
                                if f.overdue { badge("badge bad", format!("{due}, overdue")) } else { due.into_any() }
                            }}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=open title=title>
            {move || view! {
                <FindingForm control=untrack(move || control.get()) before=chosen.get() can_write=can_write on_saved=move |()| {
                    open.set(false);
                    toasts.ok("Saved.");
                    reload.update(|n| *n += 1);
                }/>
            }}
        </DetailPanel>
    }
}

#[component]
fn FindingForm(
    control: Option<(String, String)>,
    before: Option<ControlFinding>,
    can_write: bool,
    #[prop(into)] on_saved: Callback<()>,
) -> impl IntoView {
    let was = before.clone();
    let text = |f: fn(&ControlFinding) -> Option<String>| {
        RwSignal::new(was.as_ref().and_then(f).unwrap_or_default())
    };
    let title = text(|f| Some(f.title.clone()));
    let severity = text(|f| Some(f.severity.clone()));
    if severity.with_untracked(String::is_empty) {
        severity.set("medium".into());
    }
    let plan = text(|f| Some(f.plan.clone()));
    let owner = text(|f| f.owner_id.clone());
    let due = text(|f| f.due_on.clone());
    let resolution = text(|f| f.resolution.clone());
    let exists = before.is_some();
    let owned = before
        .as_ref()
        .and_then(|f| f.owner_id.clone().zip(f.owner_name.clone()));
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let id = before.as_ref().map(|f| f.id.clone());
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        busy.set(true);
        err.set(None);
        let finding = json!({
            "title": title.get_untracked(), "severity": severity.get_untracked(), "plan": plan.get_untracked(),
            "owner_id": some(owner), "due_on": some(due), "resolution": some(resolution),
        });
        let (method, url, body) = match (&id, &control) {
            (Some(id), _) => (
                "PUT",
                format!("/compliance/findings/{}", api::enc(id)),
                finding,
            ),
            (None, c) => {
                let (f, c) = c.clone().unwrap_or_default();
                let body = json!({ "framework": f, "control": c, "finding": finding });
                ("POST", "/compliance/findings".to_owned(), body)
            }
        };
        spawn_local(async move {
            let r = api::send::<Value, _>(method, &url, Some(&body)).await;
            busy.set(false);
            match r {
                Ok(_) => on_saved.run(()),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        {before.map(|f| view! {
            <p class="muted small">{format!("Added by {} on {}.", f.creator_name, short_time(&f.created_at))}
                {f.resolver_name.zip(f.resolved_at).map(|(n, at)| format!(" Resolved by {n} on {}.", short_time(&at)))}</p>
        })}
        <ErrorBanner err=err/>
        <form class="form-grid" on:submit=submit>
            <fieldset class="one" disabled=!can_write>
                <label>"What is missing?"<input required maxlength="200" prop:value=move || title.get() on:input=move |e| title.set(event_target_value(&e))/></label>
                <label>"Severity"<FilterDropdown label="Severity" value=severity options=options(&[
                    ("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low")])/></label>
                <label>"What to do about it (optional)"
                    <textarea rows="3" maxlength="4000" prop:value=move || plan.get() on:input=move |e| plan.set(event_target_value(&e))></textarea></label>
                {if can_write {
                    view! { <OwnerSelect value=owner before=owned/> }.into_any()
                } else {
                    view! { <p>{format!("Owner: {}", owned.map_or_else(|| "nobody".to_owned(), |o| o.1))}</p> }.into_any()
                }}
                <label>"Due (optional)"<input type="date" prop:value=move || due.get() on:change=move |e| due.set(event_target_value(&e))/></label>
                {exists.then(|| view! {
                    <label>"What was done? Filled in, the finding is resolved."
                        <textarea rows="3" maxlength="4000" prop:value=move || resolution.get() on:input=move |e| resolution.set(event_target_value(&e))></textarea></label>
                })}
            </fieldset>
            {can_write.then(|| view! { <div><button type="submit" disabled=move || busy.get()>"Save"</button></div> })}
        </form>
    }
}

#[component]
pub fn FindingsPage() -> impl IntoView {
    if use_session().limited() {
        return refused();
    }
    view! {
        <PageHeader title="Findings" subtitle="What is missing for a control, who does it, and until when. Add a finding on the page of its control."/>
        <Tabs/>
        <Findings control=Signal::derive(|| None) reload=RwSignal::new(0)/>
    }
    .into_any()
}
