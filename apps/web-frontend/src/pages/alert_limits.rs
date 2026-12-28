//! From which figure on hosts raise an alert: for all hosts, and for groups
//! that need other limits.

use std::collections::BTreeMap;

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, Icon, Menu, ago, badge, table_rows, use_toasts,
};
use crate::pages::notifications::SubNav;
use crate::types::{AlertLimits, HostGroup, LimitSet, LimitSetting};

const URL: &str = "/alert-limits";

/// What a limit is about, its unit, and when it alerts.
fn words(name: &str) -> (&'static str, &'static str, &'static str) {
    match name {
        "cpu_alert_percent" => ("CPU use", "%", "Mean of 15 minutes"),
        "memory_alert_percent" => ("Memory use", "%", "Mean of 15 minutes"),
        "load_alert_per_core" => ("Load per core", "", "Mean of 15 minutes"),
        "swap_alert_percent" => ("Swap use", "%", "Mean of 15 minutes"),
        "disk_alert_percent" => ("Disk space or inodes used", "%", "At once"),
        "disk_full_alert_days" => ("Disk expected to be full within", " days", "By its growth"),
        "disk_latency_alert_ms" => ("Disk response time", " ms", "For 15 minutes"),
        "interface_alert_percent" => ("Network card use", "%", "For 15 minutes"),
        "interface_errors_alert" => ("Network errors", " per second", "For 15 minutes"),
        "kernel_limit_alert_percent" => {
            ("Processes or open files", "%", "Of what the kernel allows")
        }
        "clock_alert_secs" => ("Clock difference", " seconds", "For 5 minutes"),
        "offline_alert_minutes" => ("Host not heard of for", " minutes", "At once"),
        _ => ("Other limit", "", ""),
    }
}

fn shown(name: &str, v: f64) -> String {
    if v == 0.0 {
        "Off".into()
    } else {
        format!("{v}{}", words(name).1)
    }
}

/// What applies where `set` says nothing.
fn below(l: &AlertLimits, s: &LimitSetting, group: bool) -> f64 {
    l.general
        .as_ref()
        .filter(|_| group)
        .and_then(|g| g.limits.get(&s.name))
        .copied()
        .unwrap_or(s.default)
}

/// Whose limits the form changes.
#[derive(Clone, PartialEq)]
enum Whose {
    All,
    /// A group that is chosen in the form.
    New,
    Group(String, String),
}

#[component]
pub fn AlertLimitsPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let err = RwSignal::new(None::<String>);
    let reload = RwSignal::new(0u32);
    let form = RwSignal::new(false);
    let removing = RwSignal::new(false);
    let doomed = RwSignal::new((String::new(), String::new()));
    let whose = RwSignal::new(Whose::All);
    let chosen = RwSignal::new(String::new());
    let fields = RwSignal::new(BTreeMap::<String, String>::new());
    let data = LocalResource::new(move || {
        reload.track();
        async { api::get::<AlertLimits>(URL).await }
    });
    let host_groups = LocalResource::new(|| async {
        api::get::<Vec<HostGroup>>("/host-groups")
            .await
            .unwrap_or_default()
    });
    let loaded = move || data.get().and_then(Result::ok);
    let can_write = move || session.can("notifications.write");

    let open = move |w: Whose, set: Option<&LimitSet>| {
        err.set(None);
        chosen.set(String::new());
        fields.set(
            set.map(|s| {
                s.limits
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_string()))
                    .collect()
            })
            .unwrap_or_default(),
        );
        whose.set(w);
        form.set(true);
    };
    let save = move |group: Option<String>, limits: BTreeMap<String, f64>, said: &'static str| {
        spawn_local(async move {
            let body = json!({ "group_id": group, "limits": limits });
            match api::send::<AlertLimits, _>("PUT", URL, Some(&body)).await {
                Ok(_) => {
                    toasts.ok(said);
                    form.set(false);
                    reload.update(|n| *n += 1);
                }
                Err(e) if form.get_untracked() => err.set(Some(e.message)),
                Err(e) => toasts.error(e.message),
            }
        });
    };
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let group = match whose.get_untracked() {
            Whose::All => None,
            Whose::Group(id, _) => Some(id),
            Whose::New => Some(chosen.get_untracked()),
        };
        if group.as_deref() == Some("") {
            err.set(Some("Choose a host group.".into()));
            return;
        }
        let mut limits = BTreeMap::new();
        for (name, v) in fields.get_untracked() {
            let v = v.trim().replace(',', ".");
            if v.is_empty() {
                continue;
            }
            let Ok(v) = v.parse::<f64>() else {
                err.set(Some(format!("{} must be a number.", words(&name).0)));
                return;
            };
            let settings = data
                .get_untracked()
                .and_then(Result::ok)
                .map(|l| l.settings);
            if let Some(s) = settings.iter().flatten().find(|s| s.name == name)
                && v != 0.0
                && (v < s.min || v > s.max || (s.whole && v.fract() != 0.0))
            {
                err.set(Some(format!(
                    "{} must be 0, or {} {} to {}.",
                    words(&name).0,
                    if s.whole {
                        "a whole number from"
                    } else {
                        "from"
                    },
                    s.min,
                    s.max
                )));
                return;
            }
            limits.insert(name, v);
        }
        if group.is_some() && limits.is_empty() {
            err.set(Some("Set at least one limit for the group.".into()));
            return;
        }
        save(group, limits, "Saved. It applies within a minute.");
    };

    view! {
        <SubNav subtitle="From which figure on a host raises an alert. A group can have its own limits, for example database servers that use most of their memory.">
            <Show when=move || can_write() && loaded().is_some()>
                <button type="button" on:click=move |_| open(Whose::New, None)><Icon name="plus" class="icon sm"/>"Limits for a group"</button>
            </Show>
        </SubNav>
        {move || loaded().filter(|l| !l.measured).map(|_| view! {
            <p class="notice">"Agents do not send metrics, so only the alert of silent hosts works. Turn on agent.metrics_interval_secs in the configuration of the server."</p>
        })}
        <div class="card-head section-title"><h2>"All hosts"</h2>
            // Without what is set now, saving would remove it.
            <Show when=move || can_write() && loaded().is_some()>
                <button type="button" class="ghost small" on:click=move |_| {
                    if let Some(l) = loaded() { open(Whose::All, l.general.as_ref()); }
                }>"Change"</button>
            </Show>
        </div>
        <DataTable label="Limits for all hosts">
            <thead><tr><th scope="col">"Alert on"</th><th scope="col">"From"</th>
                <th scope="col" class="hide-sm">"Measured"</th><th scope="col">"Set in"</th></tr></thead>
            <tbody>
                {move || table_rows(data.get().map(|r| r.map(|l| {
                    l.settings.iter().map(|s| (s.clone(), below(&l, s, true),
                        l.general.as_ref().is_some_and(|g| g.limits.contains_key(&s.name)))).collect::<Vec<_>>()
                })), 4, "No limits.", |(s, v, own)| {
                    let (label, _, how) = words(&s.name);
                    view! {
                        <tr>
                            <td><strong>{label}</strong></td>
                            <td>{if v == 0.0 { badge("badge", "Off") } else { shown(&s.name, v).into_any() }}</td>
                            <td class="hide-sm muted">{how}</td>
                            <td>{if own {
                                view! { "Dashboard"<div class="muted small">"Server: "{shown(&s.name, s.default)}</div> }.into_any()
                            } else {
                                view! { <span class="muted">"Server"</span> }.into_any()
                            }}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <div class="card-head section-title"><h2>"Host groups"</h2></div>
        <DataTable label="Limits of host groups">
            <thead><tr><th scope="col">"Group"</th><th scope="col">"Its own limits"</th>
                <th scope="col" class="hide-sm">"Changed"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(data.get().map(|r| r.map(|l| l.groups)), 4, "No group has its own limits.", move |g| {
                    let name = g.group_name.clone().unwrap_or_default();
                    let id = g.group_id.clone().unwrap_or_default();
                    let label = format!("Actions for {name}");
                    let which = StoredValue::new((id, name.clone(), g.clone()));
                    let own = g.limits.iter().map(|(k, v)| format!("{}: {}", words(k).0, shown(k, *v)))
                        .map(|t| view! { <span class="tag">{t}</span> }).collect_view();
                    view! {
                        <tr>
                            <td><strong>{name}</strong></td>
                            <td><div class="tags">{own}</div></td>
                            <td class="hide-sm">{ago(Some(&g.updated_at))}<div class="muted small">"By "{g.updater_name.clone()}</div></td>
                            <td>{can_write().then(|| view! { <div class="row-actions">
                                <Menu label=Signal::derive(move || label.clone()) button_class="icon-btn"
                                    trigger=ViewFn::from(|| view! { <Icon name="more"/> })>
                                    <button type="button" class="menu-item" on:click=move |_| {
                                        let (id, name, set) = which.get_value();
                                        open(Whose::Group(id, name), Some(&set));
                                    }>"Edit"</button>
                                    <button type="button" class="menu-item danger" on:click=move |_| {
                                        let (id, name, _) = which.get_value();
                                        doomed.set((id, name));
                                        removing.set(true);
                                    }>"Remove"</button>
                                </Menu>
                            </div> })}</td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <p class="muted small">"What a group sets wins over the limits for all hosts. When several groups of a host set the same limit, the one that alerts first applies."</p>
        <ConfirmDialog open=removing title="Remove the limits of this group?" confirm="Remove limits" danger=true
            on_confirm=move |()| save(Some(doomed.get_untracked().0), BTreeMap::new(), "Removed. It applies within a minute.")>
            <p>"The limits for all hosts apply to "{move || doomed.get().1}" again."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || match whose.get() {
            Whose::All => "Limits for all hosts".to_owned(),
            Whose::New => "Limits for a group".to_owned(),
            Whose::Group(_, name) => format!("Limits for {name}"),
        })>
            <ErrorBanner err=err/>
            <form on:submit=submit class="form-grid">
                <Show when=move || whose.get() == Whose::New>
                    <label>"Host group"
                        <select required prop:value=move || chosen.get() on:change=move |e| chosen.set(event_target_value(&e))>
                            <option value="">"Choose a group"</option>
                            {move || {
                                let taken: Vec<_> = loaded().map(|l| l.groups).unwrap_or_default()
                                    .into_iter().filter_map(|g| g.group_id).collect();
                                host_groups.get().unwrap_or_default().into_iter().filter(|g| !taken.contains(&g.id))
                                    .map(|g| view! { <option value=g.id.clone()>{g.name.clone()}</option> }).collect_view()
                            }}
                        </select></label>
                </Show>
                <p class="muted small">{move || if whose.get() == Whose::All {
                    "Leave a field empty to use the value of the server, shown in grey. 0 turns the alert off."
                } else {
                    "Leave a field empty to use the limit for all hosts, shown in grey. 0 turns the alert off."
                }}</p>
                <div class="limit-fields">
                    {move || {
                        let group = whose.get() != Whose::All;
                        loaded().map(|l| l.settings.iter().map(|s| {
                            let (label, unit, _) = words(&s.name);
                            let unit = unit.trim();
                            let title = if unit.is_empty() { label.to_owned() } else { format!("{label} ({unit})") };
                            let (k1, k2) = (s.name.clone(), s.name.clone());
                            view! {
                                <label>{title}
                                    <input inputmode="decimal" maxlength="12" autocomplete="off"
                                        placeholder=below(&l, s, group).to_string()
                                        title=format!("0, or {} to {}", s.min, s.max)
                                        prop:value=move || fields.with(|f| f.get(&k1).cloned().unwrap_or_default())
                                        on:input=move |e| fields.update(|f| { f.insert(k2.clone(), event_target_value(&e)); })/></label>
                            }
                        }).collect_view())
                    }}
                </div>
                <div><button type="submit">"Save"</button></div>
            </form>
        </DetailPanel>
    }
}
