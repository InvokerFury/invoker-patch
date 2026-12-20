use leptos::prelude::*;

use crate::api;
use crate::pages::short_time;
use crate::pages::users::Pager;
use crate::types::{AuditRecord, Page};

const PAGE: i64 = 50;

#[component]
pub fn AuditPage() -> impl IntoView {
    let action = RwSignal::new(String::new());
    let outcome = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let records = LocalResource::new(move || {
        let a = action.get();
        let o = outcome.get();
        let off = offset.get();
        async move {
            let mut q = format!("/audit-logs?limit={PAGE}&offset={off}");
            if !a.is_empty() {
                q.push_str(&format!("&action={}", api::enc(&a)));
            }
            if !o.is_empty() {
                q.push_str(&format!("&outcome={}", api::enc(&o)));
            }
            api::get::<Page<AuditRecord>>(&q).await
        }
    });

    view! {
        <h1>"Audit log"</h1>
        <div class="toolbar">
            <input placeholder="Action, or prefix like auth." aria-label="Filter by action"
                on:change=move |e| { offset.set(0); action.set(event_target_value(&e)); }/>
            <select aria-label="Filter by outcome" on:change=move |e| { offset.set(0); outcome.set(event_target_value(&e)); }>
                <option value="">"All outcomes"</option>
                <option value="success">"Success"</option>
                <option value="failure">"Failure"</option>
                <option value="denied">"Denied"</option>
            </select>
        </div>
        <table>
            <thead><tr>
                <th scope="col">"Time (UTC)"</th><th scope="col">"Actor"</th><th scope="col">"Action"</th>
                <th scope="col">"Target"</th><th scope="col">"Outcome"</th><th scope="col">"Client IP"</th>
            </tr></thead>
            <tbody>
                {move || records.get().map(|res| match res {
                    Err(e) => view! { <tr><td colspan="6" class="error">{e.message}</td></tr> }.into_any(),
                    Ok(page) => page.items.into_iter().map(|r| {
                        let cls = match r.outcome.as_str() { "success" => "badge ok", _ => "badge bad" };
                        view! {
                            <tr title=r.details.to_string()>
                                <td>{short_time(&r.occurred_at)}</td>
                                <td>{r.actor_name.clone().unwrap_or_else(|| r.actor_type.clone())}</td>
                                <td><code>{r.action.clone()}</code></td>
                                <td>{match (&r.target_type, &r.target_id) {
                                    (Some(t), Some(i)) => format!("{t}:{i}"),
                                    _ => String::new(),
                                }}</td>
                                <td><span class=cls>{r.outcome.clone()}</span></td>
                                <td>{r.client_ip.clone().unwrap_or_default()}</td>
                            </tr>
                        }
                    }).collect_view().into_any(),
                })}
            </tbody>
        </table>
        <Pager total=Signal::derive(move || records.get().and_then(|r| r.ok()).map(|p| p.total).unwrap_or(0)) offset=offset limit=PAGE/>
    }
}
