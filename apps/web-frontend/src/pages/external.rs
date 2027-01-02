//! External checks: websites, ports, certificates and domains, which the
//! server checks itself.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::hooks::use_query_map;
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, EmptyState, Icon, LineChart, PageHeader, Segmented,
    Series, StatCard, ago, badge, capital, epoch_ms, error_box, loading_block, now_ms, table_rows,
    thousands, use_toasts,
};
use crate::live::every;
use crate::pages::aiops::{Periods, periods};
use crate::types::{CheckHour, ExternalCheck, ExternalTarget};

const URL: &str = "/aiops/external-checks";
const SEVERITIES: &[&str] = &["low", "medium", "high", "critical"];

/// Seconds between two checks, as offered for a kind.
fn intervals(kind: &str) -> &'static [(i64, &'static str)] {
    match kind {
        "certificate" => &[
            (3600, "Every hour"),
            (21_600, "Every 6 hours"),
            (86_400, "Every day"),
        ],
        "domain" => &[
            (21_600, "Every 6 hours"),
            (43_200, "Every 12 hours"),
            (86_400, "Every day"),
        ],
        _ => &[
            (60, "Every minute"),
            (300, "Every 5 minutes"),
            (900, "Every 15 minutes"),
            (3600, "Every hour"),
        ],
    }
}

fn usual(kind: &str) -> i64 {
    match kind {
        "certificate" => 21_600,
        "domain" => 86_400,
        _ => 300,
    }
}

fn answers(t: &ExternalTarget) -> bool {
    matches!(
        t,
        ExternalTarget::Website { .. } | ExternalTarget::Port { .. }
    )
}

fn state_badge(c: &ExternalCheck) -> AnyView {
    if !c.enabled {
        return badge("badge", "Off");
    }
    match c.state.as_deref() {
        Some("ok") => badge("badge ok", "Working"),
        Some("failing") => badge("badge bad", "Failing"),
        Some(_) => badge("badge warn", "Unknown"),
        None => badge("badge", "No result yet"),
    }
}

/// The end of the certificate or registration, with the days that are left.
fn ends(at: &str) -> String {
    let day = crate::time::short_date(at);
    let left = epoch_ms(at).map(|t| ((t - now_ms()) / 86_400_000.0).floor() as i64);
    match left {
        Some(d) if d < 0 => format!("Ended on {day}"),
        Some(1) => format!("Ends on {day}, in 1 day"),
        Some(d) => format!("Ends on {day}, in {} days", thousands(d)),
        None => format!("Ends on {day}"),
    }
}

/// Never rounded up to 100 when it was down.
fn percent(p: Option<f64>) -> String {
    p.map_or_else(
        || "–".into(),
        |p| {
            if p >= 100.0 {
                "100%".into()
            } else {
                format!("{:.2}%", (p * 100.0).floor() / 100.0)
            }
        },
    )
}

fn finding(c: &ExternalCheck) -> AnyView {
    let Some(at) = c.checked_at.clone() else {
        let text = if c.enabled {
            "Comes within a minute"
        } else {
            ""
        };
        return view! { <span class="muted">{text}</span> }.into_any();
    };
    let ms = c.response_ms.filter(|_| c.state.as_deref() == Some("ok"));
    // The line with the end says the same, and how many days are left.
    let day = c.expires_at.as_deref().and_then(|e| e.get(..10));
    let detail = c
        .detail
        .clone()
        .filter(|d| !day.is_some_and(|day| d.ends_with(day)));
    view! {
        {detail.map(|d| view! { <div>{capital(&d)}</div> })}
        {c.expires_at.as_deref().map(|e| view! { <div>{ends(e)}</div> })}
        {ms.map(|ms| view! { <div>"Answered in "{if ms == 0 { "less than 1".into() } else { thousands(ms) }}" ms"</div> })}
        <div class="muted small">"Checked "{ago(Some(&at))}</div>
    }
    .into_any()
}

fn tiles(all: &[ExternalCheck]) -> impl IntoView + use<> {
    let on: Vec<&ExternalCheck> = all.iter().filter(|c| c.enabled).collect();
    let of = |s: &str| on.iter().filter(|c| c.state.as_deref() == Some(s)).count() as i64;
    let month = now_ms() + 30.0 * 86_400_000.0;
    let soon = on
        .iter()
        .filter(|c| {
            c.expires_at
                .as_deref()
                .and_then(epoch_ms)
                .is_some_and(|t| t < month)
        })
        .count() as i64;
    let (failing, unknown) = (of("failing"), of("unknown"));
    let tone = |n: i64, t: &'static str| if n > 0 { t } else { "" };
    view! {
        <div class="tiles">
            <StatCard icon="check-circle" label="Working" value=Some(thousands(of("ok"))) tone="ok"/>
            <StatCard icon="x-circle" label="Failing" value=Some(thousands(failing)) tone=tone(failing, "bad")/>
            <StatCard icon="info" label="Unknown" value=Some(thousands(unknown)) tone=tone(unknown, "warn")/>
            <StatCard icon="calendar" label="End within 30 days" value=Some(thousands(soon)) tone=tone(soon, "warn")
                hint="Certificates and domains"/>
        </div>
    }
}

#[component]
pub fn ExternalPage() -> impl IntoView {
    let toasts = use_toasts();
    let session = use_session();
    if session.limited() {
        return view! {
            <PageHeader title="Websites & domains" subtitle="Checked by the Invoker server."/>
            <EmptyState icon="globe" title="These checks belong to no host group, so your account does not show them"/>
        }
        .into_any();
    }
    let can_write = session.can("hosts.write");
    let reload = RwSignal::new(0u32);
    every(15, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<ExternalCheck>>(URL).await }
    });
    // An alert links here with its check.
    let query = use_query_map();
    let only = Memo::new(move |_| query.with(|q| q.get("check")).filter(|c| !c.is_empty()));
    let listed = move || {
        let only = only.get();
        list.get().map(|r| {
            r.map(|l| match only {
                Some(id) => l.into_iter().filter(|c| c.id == id).collect(),
                None => l,
            })
        })
    };
    let form = RwSignal::new(false);
    let editing = RwSignal::new(None::<ExternalCheck>);
    let deleting = RwSignal::new(false);
    let target = RwSignal::new(None::<ExternalCheck>);
    let history = RwSignal::new(false);
    let shown = RwSignal::new(None::<ExternalCheck>);
    let remove = move |()| {
        let Some(c) = target.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("{URL}/{}", api::enc(&c.id))).await {
                Ok(()) => toasts.ok(format!("Deleted {}.", c.name)),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    let check_now = move |id: String| {
        spawn_local(async move {
            let url = format!("{URL}/{}/run", api::enc(&id));
            match api::send::<Value, _>("POST", &url, None::<&()>).await {
                Ok(_) => toasts.ok("The check is made within a few seconds."),
                Err(e) => toasts.error(e.message),
            }
        });
    };
    view! {
        <PageHeader title="Websites & domains" subtitle="Websites, ports, SSL certificates and domain registrations. The Invoker server checks them itself; an alert is raised after two failures in a row.">
            <Show when=move || can_write>
                <button type="button" on:click=move |_| { editing.set(None); form.set(true); }>
                    <Icon name="plus" class="icon sm"/>"Add check"</button>
            </Show>
        </PageHeader>
        {move || list.get().and_then(Result::ok).filter(|l| !l.is_empty()).map(|l| tiles(&l))}
        {move || only.get().map(|_| view! {
            <p class="muted">"Only the check of one alert is shown. "<a href="/aiops/external">"Show all checks"</a></p>
        })}
        <DataTable label="Websites and domains">
            <thead><tr><th scope="col">"Check"</th><th scope="col">"State"</th>
                <th scope="col" class="hide-sm">"Found"</th><th scope="col" class="hide-md">"Uptime 24 h"</th>
                <th scope="col" class="hide-md">"Uptime 30 days"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(listed(), 6, if only.get().is_some() { "This check does not exist any more." } else { "Nothing is checked yet. Add a website, a port, an SSL certificate or a domain." }, move |c| {
                    let row = StoredValue::new(c.clone());
                    let id = c.id.clone();
                    let timed = answers(&c.target);
                    let on = c.enabled;
                    view! {
                        <tr>
                            <td class="desc"><strong>{c.name.clone()}</strong><div class="muted small">{c.target.label()}</div></td>
                            <td>{state_badge(&c)}</td>
                            <td class="hide-sm">{finding(&c)}</td>
                            <td class="hide-md tnum">{if timed { percent(c.uptime_day) } else { "–".into() }}</td>
                            <td class="hide-md tnum">{if timed { percent(c.uptime_month) } else { "–".into() }}</td>
                            <td class="right">
                                {timed.then(|| view! { <button type="button" class="ghost small" on:click=move |_| { shown.set(Some(row.get_value())); history.set(true); }>"History"</button>" " })}
                                {(can_write && on).then(|| view! { <button type="button" class="ghost small" on:click=move |_| check_now(id.clone())>"Check now"</button>" " })}
                                {can_write.then(|| view! {
                                    <button type="button" class="ghost small" on:click=move |_| { editing.set(Some(row.get_value())); form.set(true); }>"Edit"</button>" "
                                    <button type="button" class="ghost small" on:click=move |_| { target.set(Some(row.get_value())); deleting.set(true); }>"Delete"</button>
                                })}
                            </td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <ConfirmDialog open=deleting title="Delete this check?" confirm="Delete check" danger=true on_confirm=remove>
            <p>{move || target.get().map(|c| c.name)}" is no longer checked. Its history is deleted and its open alert ends."</p>
        </ConfirmDialog>
        <DetailPanel open=history title=Signal::derive(move || shown.get().map_or_else(String::new, |c| c.name))>
            {move || history.get().then(|| shown.get_untracked()).flatten().map(|c| view! { <History check=c/> })}
        </DetailPanel>
        <DetailPanel open=form title=Signal::derive(move || if editing.get().is_some() { "Edit check".to_owned() } else { "Add check".to_owned() })>
            {move || form.get().then(|| view! {
                <Form check=editing.get_untracked() on_saved=move |_: ExternalCheck| {
                    form.set(false);
                    toasts.ok("Saved. The first result comes within a minute.");
                    reload.update(|n| *n += 1);
                }/>
            })}
        </DetailPanel>
    }
    .into_any()
}

const RANGES: &[(&str, &str)] = &[("1", "24 h"), ("7", "7 days"), ("30", "30 days")];

/// Uptime and time to answer of a website or port.
#[component]
fn History(check: ExternalCheck) -> impl IntoView {
    let id = StoredValue::new(check.id.clone());
    let range = RwSignal::new("1".to_owned());
    let data = LocalResource::new(move || {
        let days = range.get();
        async move {
            let url = format!("{URL}/{}/history?days={days}", api::enc(&id.get_value()));
            let r = api::get::<Vec<CheckHour>>(&url).await;
            r.map(|h| (days.parse::<i64>().unwrap_or(1), h))
        }
    });
    view! {
        <p class="muted">{check.target.label()}</p>
        <Segmented label="Period" value=range options=RANGES/>
        {move || match data.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok((_, h))) if h.is_empty() => view! { <EmptyState icon="history" title="No results in this period"/> }.into_any(),
            Some(Ok((days, h))) => charts(&h, days).into_any(),
        }}
    }
}

fn charts(h: &[CheckHour], days: i64) -> impl IntoView + use<> {
    let step = if days <= 7 { 3600 } else { 6 * 3600 };
    let ats: Vec<&str> = h.iter().map(|b| b.start.as_str()).collect();
    let Periods {
        x,
        labels,
        short,
        index,
    } = periods(&ats, days * 86_400, step);
    let values = |f: fn(&CheckHour) -> Option<f64>| -> Vec<Option<f64>> {
        index.iter().map(|i| i.and_then(|i| f(&h[i]))).collect()
    };
    let up = vec![Series {
        name: "Uptime".into(),
        slot: 1,
        values: values(|b| b.uptime),
    }];
    let time = vec![
        Series {
            name: "Mean".into(),
            slot: 1,
            values: values(|b| b.response_ms.map(f64::round)),
        },
        Series {
            name: "Slowest".into(),
            slot: 3,
            values: values(|b| b.response_max_ms),
        },
    ];
    view! {
        <h3>"Uptime"</h3>
        <LineChart label="Uptime in percent" x=x.clone() x_labels=labels.clone() axis_labels=short.clone() series=up suffix="%"/>
        <h3>"Time to answer"</h3>
        <LineChart label="Time to answer in milliseconds" x=x x_labels=labels axis_labels=short series=time suffix=" ms"/>
        <p class="muted small">"Measured from the Invoker server. A gap means that no check was made, or that it failed during maintenance."</p>
    }
}

#[component]
fn Form(
    check: Option<ExternalCheck>,
    #[prop(into)] on_saved: Callback<ExternalCheck>,
) -> impl IntoView {
    let c = check.as_ref();
    let id = StoredValue::new(c.map(|c| c.id.clone()));
    let text = |v: Option<String>, default: &str| RwSignal::new(v.unwrap_or(default.to_owned()));
    // The fields of every kind; only those of the chosen one are sent.
    let (mut k, mut url, mut status, mut host, mut port, mut days, mut any) =
        ("website", None, None, None, None, None, false);
    match c.map(|c| c.target.clone()) {
        Some(ExternalTarget::Website {
            url: u,
            status: s,
            any_certificate,
        }) => (url, status, any) = (Some(u), s, any_certificate),
        Some(ExternalTarget::Port { host: h, port: p }) => {
            (k, host, port) = ("port", Some(h), Some(p));
        }
        Some(ExternalTarget::Certificate {
            host: h,
            port: p,
            days: d,
            any_certificate,
        }) => {
            (k, host, port, days, any) =
                ("certificate", Some(h), Some(p), Some(d), any_certificate);
        }
        Some(ExternalTarget::Domain { domain, days: d }) => {
            (k, host, days) = ("domain", Some(domain), Some(d));
        }
        None => {}
    }
    let number = |v: Option<u16>, default: &str| text(v.map(|v| v.to_string()), default);
    let name = text(c.map(|c| c.name.clone()), "");
    let severity = text(c.map(|c| c.severity.clone()), "high");
    let every = RwSignal::new(c.map_or(usual(k), |c| c.interval_secs));
    let enabled = RwSignal::new(c.is_none_or(|c| c.enabled));
    let kind = RwSignal::new(k.to_owned());
    let url = text(url, "");
    let status = number(status, "");
    let host = text(host, "");
    let port = number(port, "443");
    let days = number(days, "30");
    let any = RwSignal::new(any);
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let is = move |kinds: &'static [&'static str]| move || kinds.contains(&kind.get().as_str());
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let number = |s: RwSignal<String>| s.get_untracked().trim().parse::<u16>().ok();
        let words = |s: RwSignal<String>| s.get_untracked().trim().to_owned();
        let k = kind.get_untracked();
        let target: Value = match k.as_str() {
            "website" => {
                let u = words(url);
                let u = if u.contains("://") {
                    u
                } else {
                    format!("https://{u}")
                };
                json!({ "kind": k, "url": u, "status": number(status), "any_certificate": any.get_untracked() })
            }
            "port" => json!({ "kind": k, "host": words(host), "port": number(port) }),
            "certificate" => json!({ "kind": k, "host": words(host), "port": number(port),
                "days": number(days), "any_certificate": any.get_untracked() }),
            _ => json!({ "kind": k, "domain": words(host), "days": number(days) }),
        };
        let body = json!({
            "name": words(name), "target": target, "severity": severity.get_untracked(),
            "interval_secs": every.get_untracked(), "enabled": enabled.get_untracked(),
        });
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("{URL}/{}", api::enc(&id));
                    api::send::<ExternalCheck, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<ExternalCheck, _>(URL, &body).await,
            };
            busy.set(false);
            match r {
                Ok(c) => on_saved.run(c),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <label>"What to check"
                <select prop:value=move || kind.get() on:change=move |e| {
                    let k = event_target_value(&e);
                    every.set(usual(&k));
                    kind.set(k);
                }>
                    {[("website", "A website answers"), ("port", "A TCP port answers"),
                      ("certificate", "An SSL certificate is valid and not about to end"),
                      ("domain", "A domain registration is not about to end")]
                        .into_iter().map(|(k, l)| view! { <option value=k selected=move || kind.get() == k>{l}</option> }).collect_view()}
                </select></label>
            <label>"Name"<input required maxlength="100" placeholder="Online shop" prop:value=move || name.get()
                on:input=move |e| name.set(event_target_value(&e))/></label>
            <Show when=is(&["website"])>
                <label>"Address"<input required maxlength="1000" placeholder="https://www.example.com/" prop:value=move || url.get()
                    on:input=move |e| url.set(event_target_value(&e))/></label>
                <label>"Expected status (optional)"<input type="number" min="100" max="599" placeholder="200 to 399" prop:value=move || status.get()
                    on:input=move |e| status.set(event_target_value(&e))/></label>
            </Show>
            <Show when=is(&["port", "certificate"])>
                <label>"Host name or IP address"<input required maxlength="253" placeholder="mail.example.com" prop:value=move || host.get()
                    on:input=move |e| host.set(event_target_value(&e))/></label>
                <label>"Port"<input type="number" min="1" max="65535" required prop:value=move || port.get()
                    on:input=move |e| port.set(event_target_value(&e))/></label>
            </Show>
            <Show when=is(&["domain"])>
                <label>"Domain as registered, without www"<input required maxlength="253" placeholder="example.com" prop:value=move || host.get()
                    on:input=move |e| host.set(event_target_value(&e))/></label>
            </Show>
            <Show when=is(&["certificate", "domain"])>
                <label>"Alert when it ends within, in days"<input type="number" min="0" max="365" required prop:value=move || days.get()
                    on:input=move |e| days.set(event_target_value(&e))/></label>
            </Show>
            <Show when=is(&["website", "certificate"])>
                <label class="check"><input type="checkbox" prop:checked=move || any.get()
                    on:change=move |e| any.set(event_target_checked(&e))/>"Accept a certificate that browsers do not trust"</label>
            </Show>
            <Show when=is(&["domain"])>
                <p class="muted small">"The registry is asked for the public end date. A few registries do not publish one; the state is then Unknown."</p>
            </Show>
            <label>"How often"
                <select on:change=move |e| every.set(event_target_value(&e).parse().unwrap_or(300))>
                    {move || {
                        let now = every.get_untracked();
                        let k = kind.get();
                        let mut all: Vec<(i64, String)> = intervals(&k).iter().map(|(s, l)| (*s, (*l).to_owned())).collect();
                        // Set through the API.
                        if !all.iter().any(|(s, _)| *s == now) {
                            all.push((now, format!("Every {now} seconds")));
                        }
                        all.into_iter().map(|(s, l)| view! { <option value=s.to_string() selected=s == now>{l}</option> }).collect_view()
                    }}
                </select></label>
            <label>"Severity of the alert"
                <select prop:value=move || severity.get() on:change=move |e| severity.set(event_target_value(&e))>
                    {SEVERITIES.iter().map(|s| view! { <option value=*s selected=move || severity.get() == *s>{capital(s)}</option> }).collect_view()}
                </select></label>
            <label class="check"><input type="checkbox" prop:checked=move || enabled.get()
                on:change=move |e| enabled.set(event_target_checked(&e))/>"On"</label>
            <div class="form-row"><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}
