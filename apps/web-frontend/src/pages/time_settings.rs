//! Time zone, format and time servers, on the settings page.

use leptos::prelude::*;
use leptos::task::spawn_local;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{ago, badge, error_box, loading_block, now_ms, use_toasts};
use crate::live::every;
use crate::time::{NEAR, Style, zones};
use crate::types::{ClockCheck, TimeDisplay, TimeSettings};

const URL: &str = "/time-settings";

#[component]
pub fn TimeCard() -> impl IntoView {
    let stored = LocalResource::new(|| async { api::get::<TimeSettings>(URL).await });
    view! {
        <section class="card">
            <div class="card-head"><h2>"Time"</h2></div>
            <p class="muted">"For everyone: the dashboard, alerts, emails and PDF reports. The API and CSV files stay in UTC, and hosts keep the clock and time zone of their own system."</p>
            {move || match stored.get() {
                None => loading_block(),
                Some(Err(e)) => error_box(&e),
                Some(Ok(current)) => view! { <TimeForm current/> }.into_any(),
            }}
        </section>
    }
}

#[component]
fn TimeForm(current: TimeSettings) -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let shown = current.display.clone();
    let zone = RwSignal::new(shown.timezone.clone());
    let date = RwSignal::new(shown.date_format.clone());
    let clock = RwSignal::new(if shown.hour12 { "12" } else { "24" }.to_owned());
    let source = RwSignal::new(current.ntp_source.clone());
    let servers = RwSignal::new(current.ntp_servers.join(", "));
    let poll = RwSignal::new(current.poll_minutes.to_string());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let reload = RwSignal::new(0u32);
    let tick = RwSignal::new(0u32);
    every(1, move || tick.update(|n| *n = n.wrapping_add(1)));
    let chosen = move || TimeDisplay {
        timezone: zone.get(),
        date_format: date.get(),
        hour12: clock.get() == "12",
    };
    let style = Memo::new_with_compare(
        move |_| StoredValue::new_local(Style::new(chosen())),
        |_, _| true,
    );
    let save = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        busy.set(true);
        err.set(None);
        let list: Vec<String> = servers
            .get_untracked()
            .split([',', ' ', '\n'])
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let d = untrack(chosen);
        let body = serde_json::json!({
            "timezone": d.timezone, "date_format": d.date_format, "hour12": d.hour12,
            "ntp_source": source.get_untracked(), "ntp_servers": list,
            "poll_minutes": poll.get_untracked().parse::<i32>().unwrap_or(5),
        });
        spawn_local(async move {
            match api::send::<TimeSettings, _>("PUT", URL, Some(&body)).await {
                Ok(s) => {
                    toasts.ok("Time settings saved.");
                    busy.set(false);
                    servers.set(s.ntp_servers.join(", "));
                    reload.update(|n| *n += 1);
                    // Draws every page again when the way to write times changed.
                    let me = session.0.get_untracked();
                    if let Some(mut me) = me.filter(|m| m.time != s.display) {
                        me.time = s.display;
                        session.set(Some(me));
                    }
                }
                Err(e) => {
                    err.set(Some(e.message));
                    busy.set(false);
                }
            }
        });
    };
    let mut others = zones();
    others.retain(|z| !NEAR.iter().any(|n| n.0 == z));
    let own = shown.timezone;
    if !NEAR.iter().any(|n| n.0 == own) && !others.contains(&own) {
        others.insert(0, own);
    }
    let polls = {
        let mut p = vec![1, 5, 15, 60];
        if !p.contains(&current.poll_minutes) {
            p.push(current.poll_minutes);
        }
        p
    };
    view! {
        <form on:submit=save>
            <ErrorBanner err=err/>
            <label>"Time zone"
                <select on:change=move |e| zone.set(event_target_value(&e))>
                    <optgroup label="Indonesia">
                        {NEAR.iter().map(|(z, short)| view! {
                            <option value=*z selected=zone.get_untracked() == *z>{format!("{z} ({short})")}</option>
                        }).collect_view()}
                    </optgroup>
                    <optgroup label="All">
                        {others.into_iter().map(|z| view! {
                            <option value=z.clone() selected=zone.get_untracked() == z>{z.clone()}</option>
                        }).collect_view()}
                    </optgroup>
                </select>
            </label>
            <label>"Date"
                <select prop:value=date on:change=move |e| date.set(event_target_value(&e))>
                    {[("iso", "2026-12-28"), ("dmy", "28/12/2026"), ("text", "28 Dec 2026")].map(|(v, l)| view! {
                        <option value=v selected=date.get_untracked() == v>{l}</option>
                    }).collect_view()}
                </select>
            </label>
            <label>"Clock"
                <select on:change=move |e| clock.set(event_target_value(&e))>
                    {[("24", "24 hours (14:30)"), ("12", "12 hours (2:30 PM)")].map(|(v, l)| view! {
                        <option value=v selected=clock.get_untracked() == v>{l}</option>
                    }).collect_view()}
                </select>
            </label>
            <p>"Now: "<strong class="tnum">{move || { tick.track(); style.get().with_value(|s| s.full(now_ms())) }}</strong></p>
            <label>"Compare the server's clock with"
                <select on:change=move |e| source.set(event_target_value(&e))>
                    {[("system", "The time servers (NTP) of the system"), ("custom", "My own time servers (NTP)"), ("off", "Nothing")].map(|(v, l)| view! {
                        <option value=v selected=source.get_untracked() == v>{l}</option>
                    }).collect_view()}
                </select>
            </label>
            <Show when=move || source.get() == "custom">
                <label>"Time servers (at most 4, comma-separated)"
                    <input required maxlength="1100" placeholder="id.pool.ntp.org, 10.0.0.1" prop:value=servers
                        on:input=move |e| servers.set(event_target_value(&e))/>
                </label>
            </Show>
            <Show when=move || source.get() != "off">
                <label>"How often"
                    <select on:change=move |e| poll.set(event_target_value(&e))>
                        {polls.iter().map(|n| view! {
                            <option value=n.to_string() selected=poll.get_untracked() == n.to_string()>
                                {if *n == 1 { "Every minute".to_owned() } else { format!("Every {n} minutes") }}</option>
                        }).collect_view()}
                    </select>
                </label>
            </Show>
            <p><button type="submit" disabled=busy>"Save"</button></p>
        </form>
        <ClockStatus reload/>
    }
}

/// `0.012 s behind`.
fn seconds(ms: f64) -> String {
    let way = if ms < 0.0 { "behind" } else { "ahead" };
    format!("{:.3} s {way}", ms.abs() / 1000.0)
}

#[component]
fn ClockStatus(reload: RwSignal<u32>) -> impl IntoView {
    let toasts = use_toasts();
    let busy = RwSignal::new(false);
    let data = LocalResource::new(move || {
        reload.track();
        async { api::get::<TimeSettings>(URL).await }
    });
    every(5, move || reload.update(|n| *n = n.wrapping_add(1)));
    let check = move |_| {
        busy.set(true);
        spawn_local(async move {
            match api::send::<(), ()>("POST", "/time-settings/check", None).await {
                Ok(()) => toasts.ok("The clock is compared within a few seconds."),
                Err(e) => toasts.error(e.message),
            }
            busy.set(false);
        });
    };
    view! {
        <Transition fallback=loading_block>
            {move || data.get().map(|r| match r {
                Err(e) => error_box(&e),
                Ok(s) if s.ntp_source == "off" => view! { <p class="muted">"The clock of the server is not compared."</p> }.into_any(),
                Ok(s) if s.checks.is_empty() => view! { <p class="muted">"Not compared yet. The worker does this within a few seconds."</p> }.into_any(),
                Ok(s) => view! {
                    {s.checks.into_iter().map(machine).collect_view()}
                    <p class="muted small">"Invoker compares and warns; it does not set the clock. That is the work of chrony or systemd-timesyncd on the server."</p>
                    <button type="button" class="ghost" disabled=busy on:click=check>"Compare now"</button>
                }.into_any(),
            })}
        </Transition>
    }
}

fn machine(c: ClockCheck) -> AnyView {
    let state = match c.offset_ms {
        None => badge("badge warn", "Not known"),
        // From here on the worker sends an alert.
        Some(ms) if ms.abs() >= 10_000.0 => badge("badge bad", "Wrong"),
        Some(ms) if ms.abs() >= 1000.0 => badge("badge warn", "Slightly off"),
        Some(_) => badge("badge ok", "Right"),
    };
    let none = c.answers.is_empty();
    view! {
        <p>"Clock of "<strong>{c.machine}</strong>" "{state}" "
            {c.offset_ms.map(|ms| view! { <span class="tnum">{seconds(ms)}</span> })}
            <span class="muted small">", compared "{ago(Some(&c.checked_at))}</span></p>
        {none.then(|| view! { <p class="muted">"The system names no time server that Invoker can read, which is normal in a container. Enter your own above."</p> })}
        {(!none).then(|| view! {
            <ul class="small">
                {c.answers.into_iter().map(|a| {
                    let text = match (a.offset_ms, a.delay_ms, a.error) {
                        (Some(o), Some(d), _) => format!("{}, answered in {d:.0} ms", seconds(o)),
                        (.., e) => e.unwrap_or_else(|| "no answer".into()),
                    };
                    view! { <li><code>{a.server}</code>": "{text}</li> }
                }).collect_view()}
            </ul>
        })}
    }
    .into_any()
}
