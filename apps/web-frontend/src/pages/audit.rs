use leptos::prelude::*;

use crate::api;
use crate::components::{
    DataTable, DateRangePicker, DetailPanel, FilterDropdown, Icon, PageHeader, Pager, SearchInput,
    badge, humanize, options, table_rows,
};
use crate::pages::short_time;
use crate::types::{AuditRecord, Page};

const PAGE: i64 = 50;

/// `patch_job.approve` as `Patch job: approve`.
pub fn action_text(action: &str) -> String {
    match action.split_once('.') {
        Some((area, what)) => format!("{}: {}", humanize(area), what.replace(['_', '.'], " ")),
        None => humanize(action),
    }
}

/// The start of the day after `date`, so that the chosen day is included.
fn day_after(date: &str) -> Option<String> {
    let ms = js_sys::Date::parse(&format!("{date}T00:00:00Z"));
    if date.is_empty() || ms.is_nan() {
        return None;
    }
    let next = js_sys::Date::new(&(ms + 86_400_000.0).into());
    Some(String::from(next.to_iso_string()))
}

fn outcome_badge(o: &str) -> AnyView {
    badge(
        match o {
            "success" => "badge ok",
            "denied" => "badge warn",
            _ => "badge bad",
        },
        humanize(o),
    )
}

fn target(r: &AuditRecord) -> AnyView {
    match (&r.target_type, &r.target_id) {
        (Some(t), id) => view! {
            <span>{humanize(t)}</span>
            {id.clone().map(|i| view! { <div class="muted small clip" title=i.clone()><code>{i.clone()}</code></div> })}
        }
        .into_any(),
        _ => view! { <span class="muted">"—"</span> }.into_any(),
    }
}

#[component]
pub fn AuditPage() -> impl IntoView {
    let action = RwSignal::new(String::new());
    let outcome = RwSignal::new(String::new());
    let from = RwSignal::new(String::new());
    let to = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let filters = Signal::derive(move || {
        let mut q = String::new();
        for (key, value) in [("action", action.get()), ("outcome", outcome.get())] {
            if !value.is_empty() {
                q.push_str(&format!("&{key}={}", api::enc(&value)));
            }
        }
        if !from.get().is_empty() {
            q.push_str(&format!("&from={}T00:00:00Z", api::enc(&from.get())));
        }
        if let Some(end) = day_after(&to.get()) {
            q.push_str(&format!("&to={}", api::enc(&end)));
        }
        q
    });
    Effect::new(move |_| {
        from.track();
        to.track();
        offset.set(0);
    });
    let export_href = move || {
        format!(
            "/api/v1/audit-logs/export?{}",
            filters.get().trim_start_matches('&')
        )
    };
    let open = RwSignal::new(false);
    let chosen = RwSignal::new(None::<AuditRecord>);
    let records = LocalResource::new(move || {
        let q = format!(
            "/audit-logs?limit={PAGE}&offset={}{}",
            offset.get(),
            filters.get()
        );
        async move { api::get::<Page<AuditRecord>>(&q).await }
    });
    let total = Signal::derive(move || records.get().and_then(Result::ok).map_or(0, |p| p.total));
    view! {
        <PageHeader title="Audit log" subtitle="Who did what, from where, and whether it was allowed. Records cannot be changed."/>
        <div class="toolbar">
            <SearchInput value=action offset=offset placeholder="Action, or prefix like auth."/>
            <FilterDropdown label="Result" value=outcome offset=offset options=options(&[
                ("", "All results"), ("success", "Success"), ("failure", "Failure"), ("denied", "Denied")])/>
            <DateRangePicker from=from to=to/>
            <span class="grow"></span><a class="button" href=export_href download=""><Icon name="download" class="icon sm"/>"Export CSV"</a>
        </div>
        <DataTable label="Audit log" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr>
                <th scope="col">"Time (UTC)"</th><th scope="col">"User"</th><th scope="col">"Action"</th>
                <th scope="col">"Resource"</th><th scope="col" class="hide-sm">"Source IP"</th><th scope="col">"Result"</th>
                <th scope="col"><span class="sr-only">"Details"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(records.get().map(|r| r.map(|p| p.items)), 7, "No records match.", move |r| {
                    let rec = r.clone();
                    view! {
                        <tr>
                            <td class="nowrap">{short_time(&r.occurred_at)}</td>
                            <td>{r.actor_name.clone().unwrap_or_else(|| humanize(&r.actor_type))}</td>
                            <td>{action_text(&r.action)}<div class="muted small"><code>{r.action.clone()}</code></div></td>
                            <td>{target(&r)}</td>
                            <td class="hide-sm">{r.client_ip.clone().unwrap_or_else(|| "—".into())}</td>
                            <td>{outcome_badge(&r.outcome)}</td>
                            <td class="right"><button type="button" class="ghost small"
                                on:click=move |_| { chosen.set(Some(rec.clone())); open.set(true); }>"Details"</button></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=open title=Signal::derive(move || chosen.with(|c| c.as_ref().map(|r| action_text(&r.action)).unwrap_or_default()))>
            {move || chosen.get().map(|r| view! {
                <dl>
                    <dt>"Time (UTC)"</dt><dd>{short_time(&r.occurred_at)}</dd>
                    <dt>"User"</dt><dd>{r.actor_name.clone().unwrap_or_else(|| "—".into())}" ("{humanize(&r.actor_type)}")"</dd>
                    <dt>"Action"</dt><dd><code>{r.action.clone()}</code></dd>
                    <dt>"Resource"</dt><dd>{target(&r)}</dd>
                    <dt>"Source IP"</dt><dd>{r.client_ip.clone().unwrap_or_else(|| "—".into())}</dd>
                    <dt>"Result"</dt><dd>{outcome_badge(&r.outcome)}</dd>
                </dl>
                <h3 class="section-title">"Recorded details"</h3>
                <pre>{serde_json::to_string_pretty(&r.details).unwrap_or_default()}</pre>
            })}
        </DetailPanel>
    }
}
