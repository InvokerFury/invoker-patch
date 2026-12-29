//! How to fix a problem: the steps, and buttons for what the platform can do.
//! A button opens the prepared runbook with its preview. It starts nothing.

use leptos::prelude::*;

use crate::api;
use crate::components::{DetailPanel, Icon, badge, error_box, loading_block};
use crate::pages::dashboard::problem_href;
use crate::pages::runbooks::run_href;
use crate::types::{AlertEvent, Fix, FixAction};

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

fn steps(f: Fix, host: Option<&str>) -> AnyView {
    let actions = f
        .actions
        .iter()
        .enumerate()
        .map(|(i, a)| action(a, host, i == 0))
        .collect_view();
    view! {
        <section class="fix">
            <h3>"What it means"</h3>
            <p>{f.meaning}</p>
            {(!f.actions.is_empty()).then(|| view! {
                <h3>"Do it from here"</h3>
                <ul class="list fix-actions">{actions}</ul>
                <p class="muted small">"You see what will happen before anything starts."</p>
            })}
            <h3>{if f.actions.is_empty() { "Steps" } else { "Or do it on the host yourself" }}</h3>
            <ol class="fix-steps">{f.steps.into_iter().map(|s| view! {
                <li>{s.text}{s.command.map(|c| view! { <pre tabindex="0"><code>{c}</code></pre> })}</li>
            }).collect_view()}</ol>
        </section>
    }
    .into_any()
}

fn action(a: &FixAction, host: Option<&str>, first: bool) -> AnyView {
    let href = run_href(host, Some(&a.runbook_id), a.service.as_deref());
    let button = match &a.unavailable {
        Some(_) => badge("badge", "Not available"),
        None => {
            let class = if first { "button primary" } else { "button" };
            view! { <a class=class href=href>{a.label.clone()}</a> }.into_any()
        }
    };
    // The reasons are parts of a sentence in the answers of the API.
    let reason = a.unavailable.as_deref().map(|w| {
        let mut c = w.chars();
        let first = c.next().map(|f| f.to_uppercase().to_string());
        format!("{}{}.", first.unwrap_or_default(), c.as_str())
    });
    let available = reason.is_none();
    let name = (!available).then(|| a.label.clone());
    view! {
        <li>
            <div class="grow">
                {name.map(|n| view! { <div><strong>{n}</strong></div> })}
                <span>{a.effect.clone()}</span>
                {(available && a.changes_host).then(|| view! { <div class="muted small">"Changes the host, so somebody else approves it first."</div> })}
                {reason.map(|w| view! { <div class="muted small">{w}</div> })}
            </div>
            {button}
        </li>
    }
    .into_any()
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
