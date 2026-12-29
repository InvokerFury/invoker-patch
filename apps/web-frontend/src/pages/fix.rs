//! How to fix a problem: the steps, and buttons for what the platform can do.
//! What only reads starts with a click. What changes the host shows its steps
//! first, and the panel then follows the run to its end.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{DetailPanel, Icon, badge, error_box, loading_block};
use crate::live::every;
use crate::pages::dashboard::problem_href;
use crate::pages::runbooks::{is_open, status_badge, step_list, step_results, warning};
use crate::types::{AlertEvent, Fix, FixAction, RunbookRun};

/// The steps for one alert. Nothing for an alert that has none.
#[component]
pub fn FixSteps(id: i64, host: Option<String>) -> impl IntoView {
    let fix = LocalResource::new(move || async move {
        api::get::<Option<Fix>>(&format!("/alerts/{id}/fix")).await
    });
    move || match fix.get() {
        None => loading_block(),
        Some(Err(e)) => error_box(&e),
        Some(Ok(None)) => ().into_any(),
        Some(Ok(Some(f))) => steps(f, host.as_deref()),
    }
}

/// Request an action, and approve it at once if this person may do that alone.
async fn begin(a: &FixAction, host: &str, alone: bool) -> Result<String, String> {
    let body = json!({
        "agent_id": host, "runbook_id": a.runbook_id, "version": a.version, "service": a.service,
        "approve": alone && a.changes_host,
    });
    api::post::<RunbookRun, _>("/runbook-runs", &body)
        .await
        .map(|r| r.id)
        .map_err(|e| e.message)
}

fn steps(f: Fix, host: Option<&str>) -> AnyView {
    let run = RwSignal::new(f.open_run);
    let asked = RwSignal::new(None::<usize>);
    let busy = RwSignal::new(false);
    let err = RwSignal::new(None::<String>);
    let host = StoredValue::new(host.unwrap_or_default().to_owned());
    let (some, alone) = (!f.actions.is_empty(), f.approves_alone);
    let actions = StoredValue::new(f.actions);
    let start = move |i: usize| {
        let Some(a) = actions.with_value(|a| a.get(i).cloned()) else {
            return;
        };
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            let r = begin(&a, &host.get_value(), alone).await;
            // The panel can be closed by now.
            let _ = busy.try_set(false);
            match r {
                Ok(id) => {
                    let _ = asked.try_set(None);
                    let _ = run.try_set(Some(id));
                }
                Err(e) => {
                    let _ = err.try_set(Some(e));
                }
            }
        });
    };
    let list = move || {
        actions
            .get_value()
            .into_iter()
            .enumerate()
            .map(|(i, a)| view! { <Action a=a i=i alone=alone asked=asked busy=busy start=Callback::new(start)/> })
            .collect_view()
    };
    view! {
        <section class="fix">
            <h3>"What it means"</h3>
            <p>{f.meaning}</p>
            {move || match run.get() {
                Some(id) => view! { <Progress id=id actions=actions back=Callback::new(move |()| run.set(None))/> }.into_any(),
                None if some => view! {
                    <h3>"Do it from here"</h3>
                    <ErrorBanner err=err/>
                    <ul class="list fix-actions">{list()}</ul>
                }.into_any(),
                None => ().into_any(),
            }}
            <h3>{if some { "Or do it on the host yourself" } else { "Steps" }}</h3>
            <ol class="fix-steps">{f.steps.into_iter().map(|s| view! {
                <li>{s.text}{s.command.map(|c| view! { <pre tabindex="0"><code>{c}</code></pre> })}</li>
            }).collect_view()}</ol>
        </section>
    }
    .into_any()
}

/// One action. What only reads starts with one click; what changes the host
/// shows its steps first.
#[component]
fn Action(
    a: FixAction,
    i: usize,
    alone: bool,
    asked: RwSignal<Option<usize>>,
    busy: RwSignal<bool>,
    start: Callback<usize>,
) -> impl IntoView {
    // The reasons are parts of a sentence in the answers of the API.
    let reason = a.unavailable.as_deref().map(|w| {
        let mut c = w.chars();
        let first = c.next().map(|f| f.to_uppercase().to_string());
        format!("{}{}.", first.unwrap_or_default(), c.as_str())
    });
    let changes = a.changes_host;
    let name = reason.is_some().then(|| a.label.clone());
    let button = if reason.is_some() {
        badge("badge", "Not available")
    } else {
        let class = if i == 0 { "button" } else { "button ghost" };
        let label = a.label.clone();
        view! {
            <button type="button" class=class disabled=move || busy.get() aria-expanded=changes.then_some(move || (asked.get() == Some(i)).to_string())
                on:click=move |_| if changes { asked.update(|n| *n = (*n != Some(i)).then_some(i)) } else { start.run(i) }>{label}</button>
        }
        .into_any()
    };
    let list = StoredValue::new(a.steps);
    view! {
        <li>
            <div class="grow">
                {name.map(|n| view! { <div><strong>{n}</strong></div> })}
                <span>{a.effect}</span>
                {reason.map(|w| view! { <div class="muted small">{w}</div> })}
            </div>
            {button}
            <Show when=move || asked.get() == Some(i)>
                <div class="fix-confirm">
                    <h4>"What the host will do"</h4>
                    {step_list(&list.get_value())}
                    <p class="muted small">{warning(&list.get_value())}{if alone { "" } else { " Somebody else has to approve it first." }}</p>
                    <div class="form-row">
                        <button type="button" disabled=move || busy.get() on:click=move |_| start.run(i)>
                            {move || match (busy.get(), alone) { (true, _) => "Starting", (_, true) => "Run now", _ => "Ask for approval" }}</button>
                        <button type="button" class="ghost" on:click=move |_| asked.set(None)>"Cancel"</button>
                    </div>
                </div>
            </Show>
        </li>
    }
}

/// What to know about a run in this state.
fn says(r: &RunbookRun, ours: bool) -> &'static str {
    match (r.status.as_str(), r.changes_host) {
        ("requested", _) if r.can_decide => "It waits for your decision.",
        ("requested", _) => "Somebody else has to approve this change first.",
        ("queued", _) => "The host starts when it checks in, normally within a minute.",
        ("running", _) => "The host is working on it.",
        ("completed", true) if !ours => "Done.",
        ("completed", true) => {
            "Done. The problem closes by itself when the host reports that it is gone."
        }
        ("completed", false) => "Done. This is what the host found.",
        ("failed", _) => "It did not work. The step that failed says why.",
        _ => "Nothing was changed.",
    }
}

/// Follows a run to its end.
#[component]
fn Progress(id: String, actions: StoredValue<Vec<FixAction>>, back: Callback<()>) -> impl IntoView {
    let session = use_session();
    let href = format!("/runbooks/runs?run={}", api::enc(&id));
    let path = StoredValue::new(format!("/runbook-runs/{}", api::enc(&id)));
    let run = RwSignal::new(None::<Result<RunbookRun, api::ApiError>>);
    let load = move || {
        spawn_local(async move {
            let new = api::get::<RunbookRun>(&path.get_value()).await;
            // Written only when it differs, so that open output stays open.
            let same =
                run.try_with_untracked(|old| matches!((old, &new), (Some(Ok(a)), Ok(b)) if a == b));
            if same == Some(false) {
                run.set(Some(new));
            }
        });
    };
    load();
    // Not after an error: it stays until somebody goes back.
    every(3, move || {
        if run.with_untracked(|r| matches!(r, Some(Ok(r)) if is_open(&r.status))) {
            load();
        }
    });
    let again = move || {
        let some = actions.with_value(|a| !a.is_empty());
        some.then(|| view! { <button type="button" class="ghost" on:click=move |_| back.run(())>"Back to the actions"</button> })
    };
    let body = move |r: RunbookRun| {
        // A host works on one runbook at a time, which can be for something else.
        let ours = actions.with_value(|a| a.iter().any(|a| a.steps == r.steps));
        let waits = r.status == "requested" && !r.can_decide;
        let over = !is_open(&r.status);
        view! {
            <h3>{if ours { r.name.clone() } else { format!("Another runbook: {}", r.name) }}</h3>
            {(!ours && !over).then(|| view! { <p>"This host is busy with a runbook that is not for this problem. You can start one here when it has ended."</p> })}
            <p class="fix-state">{status_badge(&r.status)}<span>{says(&r, ours)}</span></p>
            {(waits && session.can("runbooks.approve")).then(|| view! {
                <p class="muted small">"Are you the only administrator? With "<code>"allow_self_approval = true"</code>" under "<code>"[patching]"</code>" in the configuration of the server, you approve your own requests, also those for patches."</p>
            })}
            {r.error.clone().map(|e| view! { <div class="notice warn">{e}</div> })}
            {step_results(&r)}
            <div class="form-row">
                {over.then(again)}
                <a href=href.clone()>{if r.can_decide { "Decide" } else { "Open the run" }}</a>
            </div>
        }
    };
    view! {
        <div aria-live="polite">{move || match run.get() {
            None => loading_block(),
            Some(Err(e)) => view! { {error_box(&e)}{again()} }.into_any(),
            Some(Ok(r)) => body(r).into_any(),
        }}</div>
    }
}

/// The panel of the dashboard, for the chosen problem.
#[component]
pub fn FixPanel(open: RwSignal<bool>, chosen: RwSignal<Option<AlertEvent>>) -> impl IntoView {
    let title = Signal::derive(move || {
        chosen.with(|c| c.as_ref().map(|a| a.title.clone()).unwrap_or_default())
    });
    view! {
        <DetailPanel open=open title=title>
            {move || chosen.get().map(|a| view! {
                <FixSteps id=a.id host=a.agent_id.clone()/>
                <p class="section-title"><a href=problem_href(&a)>"See the details of this problem"</a></p>
            })}
        </DetailPanel>
    }
}

/// Opens the panel for a problem.
#[component]
pub fn FixButton(
    alert: AlertEvent,
    open: RwSignal<bool>,
    chosen: RwSignal<Option<AlertEvent>>,
) -> impl IntoView {
    let label = format!("How to fix: {}", alert.title);
    view! {
        <button type="button" class="ghost small nowrap" aria-label=label
            on:click=move |_| { chosen.set(Some(alert.clone())); open.set(true); }>
            <Icon name="wrench" class="icon sm"/>"How to fix"</button>
    }
}
