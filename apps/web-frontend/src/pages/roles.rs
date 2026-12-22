use leptos::prelude::*;

use crate::api;
use crate::components::{
    DataTable, DetailPanel, PageHeader, badge, humanize, table_rows, thousands,
};
use crate::types::Role;

/// Permission codes grouped by area: `hosts.read` under `Hosts`.
fn grouped(perms: &[String]) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for p in perms {
        let (area, what) = p.split_once('.').unwrap_or((p, ""));
        let area = humanize(area);
        match out.iter_mut().find(|(a, _)| *a == area) {
            Some((_, l)) => l.push(humanize(what)),
            None => out.push((area, vec![humanize(what)])),
        }
    }
    out
}

#[component]
pub fn RolesPage() -> impl IntoView {
    let roles = LocalResource::new(|| async { api::get::<Vec<Role>>("/roles").await });
    let open = RwSignal::new(false);
    let chosen = RwSignal::new(None::<Role>);
    view! {
        <PageHeader title="Roles" subtitle="What each role may do. Built-in roles are read-only; custom roles are managed through the API."/>
        <DataTable label="Roles">
            <thead><tr>
                <th scope="col">"Role"</th><th scope="col" class="hide-sm">"Description"</th><th scope="col">"Type"</th>
                <th scope="col" class="num">"Users"</th><th scope="col" class="num">"Permissions"</th>
                <th scope="col"><span class="sr-only">"Details"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(roles.get(), 6, "No roles.", move |r| {
                    let role = r.clone();
                    view! {
                        <tr>
                            <td><strong>{humanize(&r.name)}</strong></td>
                            <td class="desc hide-sm">{r.description.clone()}</td>
                            <td>{if r.is_builtin { badge("badge info", "Built-in") } else { badge("badge", "Custom") }}</td>
                            <td class="num">{thousands(r.user_count)}</td>
                            <td class="num">{r.permissions.len()}</td>
                            <td class="right"><button type="button" class="ghost small"
                                on:click=move |_| { chosen.set(Some(role.clone())); open.set(true); }>"View permissions"</button></td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=open title=Signal::derive(move || chosen.with(|c| c.as_ref().map(|r| humanize(&r.name)).unwrap_or_default()))>
            {move || chosen.get().map(|r| view! {
                <p class="muted">{r.description.clone()}</p>
                <dl>{grouped(&r.permissions).into_iter().map(|(area, list)| view! {
                    <dt>{area}</dt><dd><ul class="chips">{list.into_iter().map(|p| view! { <li>{p}</li> }).collect_view()}</ul></dd>
                }).collect_view()}</dl>
            })}
        </DetailPanel>
    }
}
