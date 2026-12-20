use leptos::prelude::*;

use crate::api;
use crate::types::Role;

#[component]
pub fn RolesPage() -> impl IntoView {
    let roles = LocalResource::new(|| async { api::get::<Vec<Role>>("/roles").await });
    view! {
        <h1>"Roles"</h1>
        <p class="muted">"Built-in roles are read-only. Custom roles can be managed through the API."</p>
        {move || roles.get().map(|res| match res {
            Err(e) => view! { <div class="error">{e.message}</div> }.into_any(),
            Ok(list) => list.into_iter().map(|r| view! {
                <section class="card">
                    <h2>{r.name.clone()} {r.is_builtin.then(|| view! { <span class="badge">"built-in"</span> })}</h2>
                    <p class="muted">{r.description.clone()}</p>
                    <ul class="chips">{r.permissions.iter().map(|p| view! { <li>{p.clone()}</li> }).collect_view()}</ul>
                </section>
            }).collect_view().into_any(),
        })}
    }
}
