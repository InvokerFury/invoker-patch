//! Risk register: what could go wrong, how bad it is, and what is done.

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
    PageHeader, badge, capital, error_box, loading_block, options, severity_badge, table_rows,
    use_toasts,
};
use crate::pages::frameworks::{
    ControlPicker, FRAMEWORKS, OwnerSelect, Tabs, control_href, name, refused, some,
};
use crate::pages::short_time;
use crate::types::{ControlLink, Risk, RiskDetail};

const LIKELIHOOD: [&str; 5] = ["Rare", "Unlikely", "Possible", "Likely", "Almost certain"];
const IMPACT: [&str; 5] = ["Hardly any", "Minor", "Moderate", "Major", "Threatens you"];

const TREATMENTS: &[(&str, &str)] = &[
    ("", "Not decided yet"),
    ("mitigate", "Mitigate: make it smaller"),
    ("avoid", "Avoid: stop what causes it"),
    ("transfer", "Transfer: insurance or a contract"),
    ("accept", "Accept: live with it"),
];

const STATES: &[(&str, &str)] = &[
    ("undecided", "Not decided"),
    ("waiting", "Waits for a second person"),
    ("needs_review", "Review overdue"),
    ("accepted", "Accepted"),
    ("in_treatment", "In treatment"),
    ("closed", "Closed"),
];

fn state_badge(state: &str) -> AnyView {
    let class = match state {
        "undecided" | "waiting" => "badge warn",
        "needs_review" => "badge bad",
        "in_treatment" => "badge info",
        "closed" => "badge ok",
        _ => "badge",
    };
    badge(class, name(STATES, state))
}

fn review(r: &Risk) -> AnyView {
    match &r.review_on {
        Some(d) if r.overdue => badge("badge bad", format!("{d}, overdue")),
        Some(d) => d.clone().into_any(),
        None => "\u{2014}".into_any(),
    }
}

/// Same limits as the server, for the matrix and the form.
fn level(score: i64) -> &'static str {
    match score {
        ..=4 => "low",
        5..=9 => "medium",
        10..=15 => "high",
        _ => "critical",
    }
}

/// Where the risk stands with its measures.
fn place(r: &Risk) -> (i64, i64) {
    let left = r.residual_likelihood.zip(r.residual_impact);
    left.unwrap_or((r.likelihood, r.impact))
}

fn score(l: i64, i: i64) -> AnyView {
    view! { <span class="nowrap">{severity_badge(Some(level(l * i)))}" "<span class="muted small tnum">{format!("{l} × {i} = {}", l * i)}</span></span> }
        .into_any()
}

/// Open risks by likelihood and impact. A number chooses its risks.
#[component]
fn Matrix(list: Vec<Risk>, chosen: RwSignal<Option<(i64, i64)>>) -> impl IntoView {
    let count = move |at: (i64, i64)| {
        let here = |r: &&Risk| r.state != "closed" && place(r) == at;
        list.iter().filter(here).count()
    };
    view! {
        <section class="card">
            <div class="card-head"><h2>"Open risks, with the measures of today"</h2></div>
            <div class="table-scroll">
                <table class="matrix" aria-label="Open risks by likelihood and impact">
                    <thead><tr><th scope="col">"Likelihood / impact"</th>
                        {IMPACT.iter().enumerate().map(|(i, t)| view! { <th scope="col"><span class="tnum">{i + 1}</span><span class="hide-sm">{format!(" {t}")}</span></th> }).collect_view()}</tr></thead>
                    <tbody>{(1..=5).rev().map(|l: i64| view! {
                        <tr><th scope="row"><span class="tnum">{l}</span><span class="hide-sm">{format!(" {}", LIKELIHOOD[l as usize - 1])}</span></th>
                            {(1..=5).map(|i: i64| {
                                let n = count((l, i));
                                let word = level(l * i);
                                let on = move || chosen.get() == Some((l, i));
                                view! {
                                    <td class=format!("cell-{word}")>{(n > 0).then(|| view! {
                                        <button type="button" class="small" aria-pressed=move || on().to_string()
                                            aria-label=format!("{n} with likelihood {l} and impact {i}, {word}")
                                            on:click=move |_| chosen.update(|c| *c = if *c == Some((l, i)) { None } else { Some((l, i)) })>{n}</button>
                                    })}</td>
                                }
                            }).collect_view()}</tr>
                    }).collect_view()}</tbody>
                </table>
            </div>
        </section>
    }
}

/// Risks, all or those of one control. `all` shares the list of the page.
#[component]
pub(super) fn RiskList(
    #[prop(into)] control: Signal<Option<(String, String)>>,
    /// Chosen field of the matrix. Without it there is no matrix.
    all: Option<RwSignal<Option<(i64, i64)>>>,
) -> impl IntoView {
    let can_write = use_session().can("frameworks.write");
    let toasts = use_toasts();
    let reload = RwSignal::new(0u32);
    let closed = RwSignal::new(false);
    let adding = RwSignal::new(false);
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/compliance/risks?closed={}", closed.get());
        if let Some((f, c)) = control.get() {
            url.push_str(&format!(
                "&framework={}&control={}",
                api::enc(&f),
                api::enc(&c)
            ));
        }
        async move { api::get::<Vec<Risk>>(&url).await }
    });
    let shown = move || {
        let at = all.and_then(|c| c.get());
        list.get().map(|r| {
            r.map(|l| {
                let here = |r: &Risk| at.is_none_or(|at| place(r) == at && r.state != "closed");
                l.into_iter().filter(here).collect::<Vec<_>>()
            })
        })
    };
    view! {
        {move || all.and_then(|chosen| match list.get() {
            Some(Ok(l)) if !l.is_empty() => Some(view! { <Matrix list=l chosen=chosen/> }),
            _ => None,
        })}
        <div class="card-head section-title"><h2>"Risks"</h2>
            <FilterCheck label="Show closed" value=closed/>
            {move || all.filter(|c| c.get().is_some()).map(|c| view! {
                <button type="button" class="ghost small" on:click=move |_| c.set(None)>"Show all fields"</button>
            })}
            {can_write.then(|| view! { <button type="button" class="ghost small" on:click=move |_| adding.set(true)>"Add risk"</button> })}</div>
        <DataTable label="Risks">
            <thead><tr>
                <th scope="col">"Risk"</th><th scope="col">"Now"</th><th scope="col">"State"</th>
                <th scope="col" class="hide-sm">"Owner"</th><th scope="col" class="hide-sm">"Next review"</th>
            </tr></thead>
            <tbody>
                {move || table_rows(shown(), 5, "No risk.", |r| {
                    let (l, i) = place(&r);
                    view! {
                        <tr>
                            <td class="desc"><A href=format!("/risks/{}", r.id)>{format!("{}. {}", r.number, r.title)}</A>
                                <div class="muted small">{r.asset.clone()}</div></td>
                            <td>{score(l, i)}</td>
                            <td>{state_badge(&r.state)}</td>
                            <td class="hide-sm">{r.owner_name.clone()}</td>
                            <td class="hide-sm nowrap">{review(&r)}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=adding title="Add risk">
            {move || {
                let first = control.get().map(|(framework, control)| ControlLink { framework, control });
                view! {
                    <RiskForm before=None first=first on_saved=move |()| {
                        adding.set(false);
                        toasts.ok("Risk added.");
                        reload.update(|n| *n += 1);
                    }/>
                }
            }}
        </DetailPanel>
    }
}

#[component]
pub fn RisksPage() -> impl IntoView {
    if use_session().limited() {
        return refused();
    }
    view! {
        <PageHeader title="Risks" subtitle="What could go wrong, how bad it would be, and what is done about it.">
            <a class="button" href="/api/v1/reports/risks?format=csv" download=""><Icon name="download" class="icon sm"/>"CSV"</a>
            <a class="button" href="/api/v1/reports/risks?format=pdf" download=""><Icon name="download" class="icon sm"/>"PDF"</a>
        </PageHeader>
        <Tabs/>
        <RiskList control=Signal::derive(|| None) all=Some(RwSignal::new(None))/>
    }
    .into_any()
}

#[component]
pub fn RiskPage() -> impl IntoView {
    let session = use_session();
    if session.limited() {
        return refused();
    }
    let can_write = session.can("frameworks.write");
    let toasts = use_toasts();
    let params = use_params_map();
    let url = Memo::new(move |_| {
        let id = params.with(|p| p.get("id").unwrap_or_default());
        format!("/compliance/risks/{}", api::enc(&id))
    });
    let reload = RwSignal::new(0u32);
    let detail = LocalResource::new(move || {
        reload.track();
        let url = url.get();
        async move { api::get::<RiskDetail>(&url).await }
    });
    let editing = RwSignal::new(false);
    let approving = RwSignal::new(false);
    let current = move || match detail.get() {
        Some(Ok(d)) => Some(d.risk),
        _ => None,
    };
    let approve = move |()| {
        // What is on the page now, not what somebody wrote since.
        let Some(seen) = untrack(current).map(|r| r.judged_at) else {
            return;
        };
        let url = format!("{}/approve", url.get_untracked());
        spawn_local(async move {
            match api::post::<Value, _>(&url, &json!({ "judged_at": seen })).await {
                Ok(_) => toasts.ok("Agreed."),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    let title = Signal::derive(move || {
        current().map_or_else(
            || "Risk".to_owned(),
            |r| format!("{}. {}", r.number, r.title),
        )
    });
    let or = |v: Option<String>| v.filter(|v| !v.is_empty()).unwrap_or_else(|| "—".into());
    view! {
        <a class="back" href="/risks"><Icon name="chevron-left" class="icon sm"/>"All risks"</a>
        <PageHeader title=title>
            <Show when=move || can_write && current().is_some()>
                <button type="button" on:click=move |_| editing.set(true)>"Change"</button>
            </Show>
        </PageHeader>
        {move || match detail.get() {
            None => loading_block(),
            Some(Err(e)) if e.status == 404 || e.status == 400 => view! { <EmptyState icon="alert" title="This risk does not exist"/> }.into_any(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(d)) => {
                let r = d.risk;
                let next = review(&r);
                view! {
                    {d.may_approve.then(|| view! {
                        <div class="notice warn">"Somebody decided to accept this risk. It counts once a second person agrees. "
                            <button type="button" class="small" on:click=move |_| approving.set(true)>"Agree"</button></div>
                    })}
                    <div class="grid">
                        <section class="card">
                            <div class="card-head"><h2>"Risk"</h2>{state_badge(&r.state)}</div>
                            <dl>
                                <dt>"Asset"</dt><dd>{r.asset}</dd>
                                <dt>"Threat"</dt><dd class="pre-wrap">{r.threat}</dd>
                                <dt>"Weakness"</dt><dd class="pre-wrap">{or(Some(r.vulnerability))}</dd>
                                <dt>"Before measures"</dt><dd>{score(r.likelihood, r.impact)}</dd>
                                <dt>"Measures"</dt><dd class="pre-wrap">{or(Some(r.measures))}</dd>
                                <dt>"What is left"</dt><dd>{match r.residual_likelihood.zip(r.residual_impact) {
                                    Some((l, i)) => score(l, i),
                                    None => view! { <span class="muted">"Not rated"</span> }.into_any(),
                                }}</dd>
                                <dt>"Treatment"</dt><dd>{name(TREATMENTS, r.treatment.as_deref().unwrap_or_default())}</dd>
                                <dt>"Reason"</dt><dd class="pre-wrap">{or(Some(r.reason))}</dd>
                                <dt>"Plan"</dt><dd class="pre-wrap">{or(Some(r.plan))}</dd>
                                <dt>"Owner"</dt><dd>{or(r.owner_name)}</dd>
                                <dt>"Next review"</dt><dd>{next}</dd>
                                <dt>"Decided by"</dt><dd>{format!("{}, {}", r.judge_name, short_time(&r.judged_at))}</dd>
                                {r.approver_name.map(|a| view! { <dt>"Agreed by"</dt><dd>{a}</dd> })}
                                {r.closed_reason.map(|c| view! { <dt>"Closed because"</dt><dd class="pre-wrap">{c}</dd> })}
                                <dt>"Added by"</dt><dd>{format!("{}, {}", r.creator_name, short_time(&r.created_at))}</dd>
                            </dl>
                        </section>
                        <div>
                            <section class="card">
                                <div class="card-head"><h2>"Controls that treat it"</h2></div>
                                {if r.controls.is_empty() {
                                    view! { <p class="muted">"No control chosen."</p> }.into_any()
                                } else {
                                    view! { <ul class="plain">{r.controls.into_iter().map(|c| view! {
                                        <li><A href=control_href(&c.framework, &c.control)>{format!("{}, {}", name(&FRAMEWORKS, &c.framework), c.control)}</A></li>
                                    }).collect_view()}</ul> }.into_any()
                                }}
                            </section>
                            <section class="card">
                                <div class="card-head"><h2>"History"</h2></div>
                                <table aria-label="Earlier ratings and decisions"><tbody>{d.history.into_iter().map(|h| {
                                    let e = h.entry;
                                    let (l, i) = e.residual_likelihood.zip(e.residual_impact).unwrap_or((e.likelihood, e.impact));
                                    let what = match (&e.closed_reason, &e.treatment) {
                                        (Some(c), _) => format!("Closed: {c}"),
                                        (None, Some(t)) if e.reason.is_empty() => capital(t),
                                        (None, Some(t)) => format!("{}: {}", capital(t), e.reason),
                                        (None, None) => "Not decided".to_owned(),
                                    };
                                    view! {
                                        <tr><td class="nowrap muted small">{short_time(&h.at)}</td>
                                            <td>{score(l, i)}
                                                <div class="pre-wrap small">{what}</div>
                                                {e.review_on.map(|d| view! { <div class="muted small">{format!("Review on {d}")}</div> })}
                                                <div class="muted small">{if h.approved { format!("{} agreed", h.actor_name) } else { h.actor_name }}</div></td></tr>
                                    }
                                }).collect_view()}</tbody></table>
                            </section>
                        </div>
                    </div>
                }.into_any()
            }
        }}
        <DetailPanel open=editing title="Change risk">
            {move || view! {
                <RiskForm before=untrack(current) first=None on_saved=move |()| {
                    editing.set(false);
                    toasts.ok("Saved.");
                    reload.update(|n| *n += 1);
                }/>
            }}
        </DetailPanel>
        <ConfirmDialog open=approving title="Agree to accept this risk?" confirm="Agree" on_confirm=approve>
            <p>"Your name is kept with the reason. Another rating, reason or date has to be agreed to again."</p>
        </ConfirmDialog>
    }
    .into_any()
}

/// A select from 1 to 5, or nothing.
fn scale(words: [&'static str; 5], none: Option<&str>) -> Vec<(String, String)> {
    let mut o: Vec<_> = none
        .map(|n| (String::new(), n.to_owned()))
        .into_iter()
        .collect();
    o.extend(
        words
            .iter()
            .enumerate()
            .map(|(i, w)| ((i + 1).to_string(), format!("{} {w}", i + 1))),
    );
    o
}

#[component]
fn RiskForm(
    before: Option<Risk>,
    first: Option<ControlLink>,
    #[prop(into)] on_saved: Callback<()>,
) -> impl IntoView {
    let was = before.clone();
    let text = |f: fn(&Risk) -> Option<String>| {
        RwSignal::new(was.as_ref().and_then(f).unwrap_or_default())
    };
    let title = text(|r| Some(r.title.clone()));
    let asset = text(|r| Some(r.asset.clone()));
    let threat = text(|r| Some(r.threat.clone()));
    let vulnerability = text(|r| Some(r.vulnerability.clone()));
    let likelihood = text(|r| Some(r.likelihood.to_string()));
    let impact = text(|r| Some(r.impact.to_string()));
    let measures = text(|r| Some(r.measures.clone()));
    let left_likelihood = text(|r| r.residual_likelihood.map(|n| n.to_string()));
    let left_impact = text(|r| r.residual_impact.map(|n| n.to_string()));
    let treatment = text(|r| r.treatment.clone());
    let reason = text(|r| Some(r.reason.clone()));
    let plan = text(|r| Some(r.plan.clone()));
    let owner = text(|r| r.owner_id.clone());
    let review = text(|r| r.review_on.clone());
    let closed = text(|r| r.closed_reason.clone());
    let controls = before.as_ref().map(|r| r.controls.clone());
    let controls = controls.unwrap_or_else(|| first.into_iter().collect());
    let controls = RwSignal::new(controls.into_iter().collect::<BTreeSet<_>>());
    let owned = before
        .as_ref()
        .and_then(|r| r.owner_id.clone().zip(r.owner_name.clone()));
    let id = before.as_ref().map(|r| r.id.clone());
    let exists = id.is_some();
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let number = |s: RwSignal<String>| s.get_untracked().parse::<i64>().ok();
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        let (Some(l), Some(i)) = (number(likelihood), number(impact)) else {
            err.set(Some("Choose the likelihood and the impact.".into()));
            return;
        };
        busy.set(true);
        err.set(None);
        let body = json!({
            "title": title.get_untracked(), "asset": asset.get_untracked(), "threat": threat.get_untracked(),
            "vulnerability": vulnerability.get_untracked(), "likelihood": l, "impact": i,
            "measures": measures.get_untracked(), "residual_likelihood": number(left_likelihood),
            "residual_impact": number(left_impact), "treatment": some(treatment), "reason": reason.get_untracked(),
            "plan": plan.get_untracked(), "owner_id": some(owner), "review_on": some(review),
            "controls": controls.get_untracked(), "closed_reason": some(closed),
        });
        let (method, url) = match &id {
            Some(id) => ("PUT", format!("/compliance/risks/{}", api::enc(id))),
            None => ("POST", "/compliance/risks".to_owned()),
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
    let accept = move || treatment.with(|t| t == "accept");
    let area = |label: &'static str, value: RwSignal<String>, max: &'static str| {
        view! {
            <label>{label}<textarea rows="2" maxlength=max prop:value=move || value.get() on:input=move |e| value.set(event_target_value(&e))></textarea></label>
        }
    };
    view! {
        <ErrorBanner err=err/>
        <form class="form-grid" on:submit=submit>
            <fieldset class="one">
                <label>"Title"<input required maxlength="200" prop:value=move || title.get() on:input=move |e| title.set(event_target_value(&e))/></label>
                <label>"Asset: what would be harmed?"<input required maxlength="200" prop:value=move || asset.get() on:input=move |e| asset.set(event_target_value(&e))/></label>
                <label>"Threat: what could happen?"<textarea rows="2" required maxlength="2000" prop:value=move || threat.get() on:input=move |e| threat.set(event_target_value(&e))></textarea></label>
                {area("Weakness that makes it possible (optional)", vulnerability, "2000")}
                <label>"Likelihood before measures"<FilterDropdown label="Likelihood before measures" value=likelihood options=scale(LIKELIHOOD, Some("Choose"))/></label>
                <label>"Impact before measures"<FilterDropdown label="Impact before measures" value=impact options=scale(IMPACT, Some("Choose"))/></label>
                {area("Measures that are already in place (optional)", measures, "4000")}
                <label>"Likelihood with them"<FilterDropdown label="Likelihood with measures" value=left_likelihood options=scale(LIKELIHOOD, Some("Not rated"))/></label>
                <label>"Impact with them"<FilterDropdown label="Impact with measures" value=left_impact options=scale(IMPACT, Some("Not rated"))/></label>
                <label>"Treatment"<FilterDropdown label="Treatment" value=treatment options=options(TREATMENTS)/></label>
                <Show when=accept><p class="muted small">"Needs a reason, a review within a year, and the agreement of a second person."</p></Show>
                {area("Reason for the treatment", reason, "4000")}
                {area("Plan (optional)", plan, "4000")}
                <OwnerSelect value=owner before=owned/>
                <label>"Next review"<input type="date" required=accept prop:value=move || review.get() on:change=move |e| review.set(event_target_value(&e))/></label>
                {exists.then(|| area("Why is it no risk any more? Filled in, it is closed.", closed, "4000"))}
            </fieldset>
            <ControlPicker chosen=controls/>
            <div><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}
