//! Page headers, cards, badges, filters, table states and time formatting.

use leptos::prelude::*;

use super::icon::Icon;
use crate::api::ApiError;

// ------------------------------------------------------------------- time

pub fn now_ms() -> f64 {
    js_sys::Date::now()
}

/// Milliseconds since the epoch, when `ts` parses.
pub fn epoch_ms(ts: &str) -> Option<f64> {
    let v = js_sys::Date::parse(ts);
    v.is_finite().then_some(v)
}

/// `5 min ago`, `in 3 h`, `12 days ago`.
pub fn relative(ts: &str) -> String {
    let Some(ms) = epoch_ms(ts) else {
        return ts.to_owned();
    };
    let secs = (now_ms() - ms) / 1000.0;
    let s = secs.abs();
    let text = if s < 60.0 {
        return "just now".into();
    } else if s < 3600.0 {
        format!("{:.0} min", (s / 60.0).floor())
    } else if s < 86_400.0 {
        format!("{:.0} h", (s / 3600.0).floor())
    } else {
        let d = (s / 86_400.0).floor();
        format!("{d:.0} {}", if d < 2.0 { "day" } else { "days" })
    };
    if secs >= 0.0 {
        format!("{text} ago")
    } else {
        format!("in {text}")
    }
}

/// Relative time with the exact time on hover.
pub fn ago(ts: Option<&str>) -> AnyView {
    match ts {
        None => view! { <span class="muted">"never"</span> }.into_any(),
        Some(t) => view! {
            <time class="nowrap" datetime=t.to_owned() title=crate::time::full_time(t)>{relative(t)}</time>
        }
        .into_any(),
    }
}

/// Elapsed time between two timestamps, or until now while it runs.
pub fn duration(start: Option<&str>, end: Option<&str>) -> String {
    let Some(a) = start.and_then(epoch_ms) else {
        return "—".into();
    };
    let b = end.and_then(epoch_ms).unwrap_or_else(now_ms);
    let s = ((b - a) / 1000.0).max(0.0) as i64;
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min {} s", s / 60, s % 60),
        3600..86_400 => format!("{} h {} min", s / 3600, s % 3600 / 60),
        _ => format!("{} d {} h", s / 86_400, s % 86_400 / 3600),
    }
}

/// `12345` as `12,345`.
pub fn thousands(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 { format!("-{out}") } else { out }
}

// ------------------------------------------------------------ page and card

#[component]
pub fn PageHeader(
    #[prop(into)] title: Signal<String>,
    #[prop(into, optional)] subtitle: Option<String>,
    /// Buttons on the right.
    #[prop(optional)]
    children: Option<Children>,
) -> impl IntoView {
    view! {
        <div class="page-head">
            <div>
                <h1>{move || title.get()}</h1>
                {subtitle.map(|s| view! { <p>{s}</p> })}
            </div>
            {children.map(|c| view! { <div class="page-actions">{c()}</div> })}
        </div>
    }
}

/// One headline number. `value: None` shows "Not available", never a guess.
#[component]
pub fn StatCard(
    icon: &'static str,
    #[prop(into)] label: String,
    value: Option<String>,
    /// `ok`, `warn`, `bad`, `high`, `info`, `accent` or empty.
    #[prop(optional)]
    tone: &'static str,
    #[prop(into, optional)] hint: Option<String>,
    #[prop(into, optional)] href: Option<String>,
    #[prop(into, optional)] title: Option<String>,
) -> impl IntoView {
    let class = format!(
        "tile {}{}",
        if tone.is_empty() {
            String::new()
        } else {
            format!("tone-{tone}")
        },
        if value.is_none() { " na" } else { "" }
    );
    let body = view! {
        <span class="ic"><Icon name=icon/></span>
        <span class="body">
            <span class="label">{label}</span>
            <span class="num">{value.unwrap_or_else(|| "Not available".into())}</span>
            {hint.map(|h| view! { <span class="hint">{h}</span> })}
        </span>
    };
    match href {
        Some(h) => view! { <a class=class href=h title=title>{body}</a> }.into_any(),
        None => view! { <div class=class title=title>{body}</div> }.into_any(),
    }
}

/// One number of a [`strip`]. `value: None` shows "Not available".
pub struct Figure {
    pub label: String,
    pub value: Option<String>,
    pub hint: String,
    /// `warn` or `bad` for what needs a person, else empty.
    pub tone: &'static str,
    pub href: Option<String>,
}

/// Numbers that belong together, on one surface. Only a problem has a colour,
/// and its hint says what it is.
pub fn strip(columns: u8, figures: Vec<Figure>) -> AnyView {
    if figures.is_empty() {
        return ().into_any();
    }
    view! {
        <div class=format!("strip cols-{columns}")>
            {figures.into_iter().map(|f| {
                let class = match f.tone { "" => "fig".to_owned(), t => format!("fig tone-{t}") };
                let class = if f.value.is_none() { class + " na" } else { class };
                let body = view! {
                    <span class="label">{f.label}</span>
                    <span class="num">{f.value.unwrap_or_else(|| "Not available".into())}</span>
                    <span class="hint">{f.hint}</span>
                };
                match f.href {
                    Some(h) => view! { <a class=class href=h>{body}</a> }.into_any(),
                    None => view! { <div class=class>{body}</div> }.into_any(),
                }
            }).collect_view()}
        </div>
    }
    .into_any()
}

/// Placeholder cards while numbers load.
pub fn stat_skeletons(n: usize) -> AnyView {
    view! {
        <div class="tiles" aria-busy="true">
            {(0..n).map(|_| view! {
                <div class="tile"><span class="body"><span class="sk"></span><span class="sk num" style:margin-top="8px"></span></span></div>
            }).collect_view()}
        </div>
    }
    .into_any()
}

// ------------------------------------------------------------------ badges

pub fn badge(class: &'static str, text: impl Into<String>) -> AnyView {
    view! { <span class=class>{text.into()}</span> }.into_any()
}

/// CVSS, vendor or platform severity: critical, high, medium, low.
pub fn severity_badge(sev: Option<&str>) -> AnyView {
    match sev {
        None => view! { <span class="muted">"unscored"</span> }.into_any(),
        Some(s) => {
            let class = match s {
                "critical" => "badge risk-critical",
                "high" | "important" => "badge risk-high",
                "medium" | "moderate" => "badge risk-medium",
                "low" => "badge risk-low",
                _ => "badge",
            };
            badge(class, capital(s))
        }
    }
}

pub fn kev_badge() -> AnyView {
    view! { <span class="badge kev" title="In the CISA Known Exploited Vulnerabilities catalog">"KEV"</span> }.into_any()
}

/// `completed_with_failures` as `Completed with failures`.
pub fn humanize(s: &str) -> String {
    capital(&s.replace('_', " "))
}

pub fn capital(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

// ------------------------------------------------- empty, loading and error

#[component]
pub fn EmptyState(
    icon: &'static str,
    #[prop(into)] title: String,
    #[prop(into, optional)] text: Option<String>,
    #[prop(optional)] children: Option<Children>,
) -> impl IntoView {
    view! {
        <div class="empty">
            <Icon name=icon/>
            <strong>{title}</strong>
            {text.map(|t| view! { <p>{t}</p> })}
            {children.map(|c| c())}
        </div>
    }
}

pub fn loading_block() -> AnyView {
    view! { <div class="sk block" role="status" aria-label="Loading"></div> }.into_any()
}

pub fn error_box(e: &ApiError) -> AnyView {
    let text = if e.status == 403 {
        "You do not have permission to see this.".to_owned()
    } else {
        e.message.clone()
    };
    view! { <div class="error" role="alert">{text}</div> }.into_any()
}

/// Placeholder rows while a table loads.
pub fn loading_rows(cols: usize) -> AnyView {
    (0..5)
        .map(|_| view! {
            <tr aria-hidden="true">{(0..cols).map(|_| view! { <td><span class="sk"></span></td> }).collect_view()}</tr>
        })
        .collect_view()
        .into_any()
}

/// Table body for a loaded list: skeleton rows, an error row, an empty row
/// or the rows themselves.
pub fn table_rows<T, V: IntoView + 'static>(
    data: Option<Result<Vec<T>, ApiError>>,
    cols: usize,
    empty: &str,
    row: impl Fn(T) -> V,
) -> AnyView {
    match data {
        None => loading_rows(cols),
        Some(Err(e)) => view! { <tr><td colspan=cols>{error_box(&e)}</td></tr> }.into_any(),
        Some(Ok(items)) if items.is_empty() => view! {
            <tr><td colspan=cols><div class="empty"><Icon name="search"/><p>{empty.to_owned()}</p></div></td></tr>
        }
        .into_any(),
        Some(Ok(items)) => items.into_iter().map(row).collect_view().into_any(),
    }
}

// ------------------------------------------------------------------ tables

/// A bordered table with horizontal scrolling; put a `Pager` in `footer`.
#[component]
pub fn DataTable(
    children: Children,
    #[prop(optional, into)] footer: Option<AnyView>,
    #[prop(into)] label: String,
) -> impl IntoView {
    let region = label.clone();
    view! {
        <div class="table-card">
            <div class="table-scroll" tabindex="0" role="region" aria-label=region>
                <table aria-label=label>{children()}</table>
            </div>
            {footer}
        </div>
    }
}

/// A column header that sorts by `key`.
#[component]
pub fn SortTh(
    sort: RwSignal<String>,
    offset: RwSignal<i64>,
    key: &'static str,
    label: &'static str,
    #[prop(optional)] class: &'static str,
) -> impl IntoView {
    view! {
        <th scope="col" class=class aria-sort=move || if sort.get() == key { "other" } else { "none" }>
            <button type="button" class="sort" title=format!("Sort by {}", label.to_lowercase())
                aria-pressed=move || (sort.get() == key).to_string()
                on:click=move |_| { offset.set(0); sort.set(key.to_owned()); }>
                {label}
                {move || (sort.get() == key).then(|| view! { <Icon name="chevron-down" class="icon sm"/> })}
            </button>
        </th>
    }
}

#[component]
pub fn Pager(#[prop(into)] total: Signal<i64>, offset: RwSignal<i64>, limit: i64) -> impl IntoView {
    view! {
        <div class="pager" class:one=move || { offset.get() == 0 && total.get() <= limit }>
            <span class="muted tnum">{move || {
                let t = total.get();
                let start = if t == 0 { 0 } else { offset.get() + 1 };
                format!("Showing {}–{} of {}", thousands(start), thousands((offset.get() + limit).min(t)), thousands(t))
            }}</span>
            <div class="buttons">
                <button type="button" class="ghost small" disabled=move || offset.get() == 0
                    on:click=move |_| offset.update(|o| *o = (*o - limit).max(0))>"Previous"</button>
                <button type="button" class="ghost small" disabled=move || { offset.get() + limit >= total.get() }
                    on:click=move |_| offset.update(|o| *o += limit)>"Next"</button>
            </div>
        </div>
    }
}

// ----------------------------------------------------------------- filters

/// Search box that applies 250 ms after typing stops, so a word is one
/// request instead of one per key.
#[component]
pub fn SearchInput(
    value: RwSignal<String>,
    #[prop(optional)] offset: Option<RwSignal<i64>>,
    placeholder: &'static str,
) -> impl IntoView {
    let pending = StoredValue::new(None::<TimeoutHandle>);
    let on_input = move |e| {
        let text = event_target_value(&e);
        if let Some(h) = pending.get_value() {
            h.clear();
        }
        pending.set_value(
            set_timeout_with_handle(
                move || {
                    if let Some(o) = offset {
                        o.set(0);
                    }
                    value.set(text);
                },
                std::time::Duration::from_millis(250),
            )
            .ok(),
        );
    };
    on_cleanup(move || {
        if let Some(h) = pending.try_get_value().flatten() {
            h.clear();
        }
    });
    view! {
        <div class="search">
            <Icon name="search" class="icon sm"/>
            <input type="search" placeholder=placeholder aria-label=placeholder autocomplete="off"
                prop:value=move || value.get() on:input=on_input/>
        </div>
    }
}

/// A select over `(value, label)` options. The chosen option is marked with
/// `selected`, so it holds when options arrive after the value.
#[component]
pub fn FilterDropdown(
    label: &'static str,
    value: RwSignal<String>,
    #[prop(optional)] offset: Option<RwSignal<i64>>,
    #[prop(into)] options: Signal<Vec<(String, String)>>,
) -> impl IntoView {
    view! {
        <select aria-label=label title=label on:change=move |e| {
            if let Some(o) = offset { o.set(0); }
            value.set(event_target_value(&e));
        }>
            {move || options.get().into_iter().map(|(v, l)| {
                let own = v.clone();
                view! { <option value=v selected=move || value.get() == own>{l}</option> }
            }).collect_view()}
        </select>
    }
}

/// Fixed options for `FilterDropdown`.
pub fn options(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(v, l)| ((*v).to_owned(), (*l).to_owned()))
        .collect()
}

#[component]
pub fn FilterCheck(
    label: &'static str,
    value: RwSignal<bool>,
    #[prop(optional)] offset: Option<RwSignal<i64>>,
) -> impl IntoView {
    view! {
        <label class="check">
            <input type="checkbox" prop:checked=move || value.get() on:change=move |e| {
                if let Some(o) = offset { o.set(0); }
                value.set(event_target_checked(&e));
            }/>
            {label}
        </label>
    }
}

/// From and to dates (`YYYY-MM-DD`); empty means open-ended.
#[component]
pub fn DateRangePicker(
    from: RwSignal<String>,
    to: RwSignal<String>,
    /// The days are in UTC, not in the zone of the installation.
    #[prop(optional, into)]
    utc: Signal<bool>,
) -> impl IntoView {
    let head = move |what: &'static str| {
        move || {
            if utc.get() {
                format!("{what} (UTC)")
            } else {
                crate::time::heading(what)
            }
        }
    };
    view! {
        <label>{head("From")}
            <input type="date" max=move || to.get() prop:value=move || from.get()
                on:change=move |e| from.set(event_target_value(&e))/>
        </label>
        <label>{head("To")}
            <input type="date" min=move || from.get() prop:value=move || to.get()
                on:change=move |e| to.set(event_target_value(&e))/>
        </label>
    }
}

/// A row of mutually exclusive buttons, e.g. chart periods.
#[component]
pub fn Segmented(
    label: &'static str,
    value: RwSignal<String>,
    options: &'static [(&'static str, &'static str)],
) -> impl IntoView {
    view! {
        <div class="seg" role="group" aria-label=label>
            {options.iter().map(|(v, l)| view! {
                <button type="button" aria-pressed=move || (value.get() == *v).to_string()
                    on:click=move |_| value.set((*v).to_owned())>{*l}</button>
            }).collect_view()}
        </div>
    }
}

// -------------------------------------------------------------------- tabs

/// Tab list with arrow-key movement. `tabs` is `(key, label)`.
#[component]
pub fn TabNavigation(
    #[prop(into)] tabs: Signal<Vec<(&'static str, String)>>,
    active: RwSignal<String>,
    label: &'static str,
) -> impl IntoView {
    let list = NodeRef::<leptos::html::Div>::new();
    // A long list scrolls sideways: keep the open tab in sight.
    Effect::new(move || {
        active.track();
        tabs.track();
        request_animation_frame(move || {
            let Some(l) = list.try_get_untracked().flatten() else {
                return;
            };
            if let Some(tab) = l.query_selector("[aria-selected='true']").ok().flatten() {
                let (l_box, tab) = (l.get_bounding_client_rect(), tab.get_bounding_client_rect());
                let hidden =
                    (tab.right() - l_box.right()).max(0.0) - (l_box.left() - tab.left()).max(0.0);
                if hidden != 0.0 {
                    l.set_scroll_left(l.scroll_left() + hidden.round() as i32);
                }
            }
        });
    });
    let on_key = move |e: leptos::ev::KeyboardEvent| {
        let step = match e.key().as_str() {
            "ArrowRight" => 1,
            "ArrowLeft" => -1,
            _ => return,
        };
        e.prevent_default();
        let keys: Vec<&str> = tabs.with_untracked(|t| t.iter().map(|(k, _)| *k).collect());
        let n = keys.len() as i32;
        let cur = active.with_untracked(|a| keys.iter().position(|k| k == a).unwrap_or(0)) as i32;
        let next = (cur + step).rem_euclid(n.max(1)) as usize;
        if let Some(k) = keys.get(next) {
            active.set((*k).to_owned());
            if let Some(el) = list.get_untracked().and_then(|l| {
                l.query_selector(&format!("[data-tab='{k}']"))
                    .ok()
                    .flatten()
            }) {
                use wasm_bindgen::JsCast;
                let _ = el.dyn_into::<web_sys::HtmlElement>().map(|b| b.focus());
            }
        }
    };
    view! {
        <div class="tabs" role="tablist" aria-label=label node_ref=list on:keydown=on_key>
            {move || tabs.get().into_iter().map(|(key, text)| view! {
                <button type="button" role="tab" class="tab" data-tab=key
                    aria-selected=move || (active.get() == key).to_string()
                    tabindex=move || if active.get() == key { "0" } else { "-1" }
                    on:click=move |_| active.set(key.to_owned())>{text}</button>
            }).collect_view()}
        </div>
    }
}
