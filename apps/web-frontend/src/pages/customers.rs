//! The customers that share this installation. Only its operator sees this
//! page; what a customer owns is visible to the accounts of that customer.

use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::json;

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, Icon, PageHeader, ago, badge, table_rows, thousands,
    use_toasts,
};
use crate::types::Tenant;

#[component]
pub fn CustomersPage() -> impl IntoView {
    if !use_session().can_shared("tenants.write") {
        return view! {
            <PageHeader title="Customers" subtitle="Customers that share this installation."/>
            <p class="muted">"Only the operator of the installation can see its customers."</p>
        }
        .into_any();
    }
    let toasts = use_toasts();
    let reload = RwSignal::new(0u32);
    let customers = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<Tenant>>("/tenants").await }
    });
    let adding = RwSignal::new(false);
    let renaming = RwSignal::new(false);
    let pausing = RwSignal::new(false);
    let target = RwSignal::new(None::<Tenant>);

    let set_active = move |t: Tenant| {
        spawn_local(async move {
            let body = json!({ "is_active": !t.is_active });
            match api::send::<Tenant, _>("PATCH", &format!("/tenants/{}", t.id), Some(&body)).await
            {
                Ok(t) => {
                    toasts.ok(format!(
                        "{} {}.",
                        t.name,
                        if t.is_active { "resumed" } else { "paused" }
                    ));
                    reload.update(|n| *n += 1);
                }
                Err(e) => toasts.error(e.message),
            }
        });
    };

    view! {
        <PageHeader title="Customers" subtitle="Each customer has its own users, hosts, jobs, reports and audit log, and sees nothing of the others.">
            <button type="button" on:click=move |_| adding.set(true)><Icon name="plus" class="icon sm"/>"Add customer"</button>
        </PageHeader>
        <DataTable label="Customers">
            <thead><tr>
                <th scope="col">"Customer"</th><th scope="col">"Status"</th>
                <th scope="col" class="num">"Users"</th><th scope="col" class="num">"Hosts"</th>
                <th scope="col" class="hide-sm">"Added"</th><th scope="col"><span class="sr-only">"Actions"</span></th>
            </tr></thead>
            <tbody>
                {move || table_rows(customers.get(), 6, "No customers.", move |t| {
                    let row = StoredValue::new(t.clone());
                    let active = t.is_active;
                    view! {
                        <tr>
                            <td><strong>{t.name}</strong>
                                {t.is_operator.then(|| view! { " "{badge("badge info", "Operator")} })}</td>
                            <td>{if active { badge("badge ok", "Active") } else { badge("badge warn", "Paused") }}</td>
                            <td class="num">{thousands(t.users)}</td>
                            <td class="num">{thousands(t.hosts)}</td>
                            <td class="muted hide-sm">{ago(Some(&t.created_at))}</td>
                            <td class="right nowrap">
                                <button type="button" class="ghost small"
                                    on:click=move |_| { target.set(Some(row.get_value())); renaming.set(true); }>"Rename"</button>
                                {(!t.is_operator).then(|| view! { " "
                                    <button type="button" class="ghost small" on:click=move |_| {
                                        if active { target.set(Some(row.get_value())); pausing.set(true); } else { set_active(row.get_value()); }
                                    }>{if active { "Pause" } else { "Resume" }}</button>
                                })}
                            </td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <p class="muted small">"You cannot open a customer's data from here. That takes an account of the customer, which its administrator can create for you."</p>
        <ConfirmDialog open=pausing title="Pause this customer?" confirm="Pause customer" danger=true
            on_confirm=move |()| if let Some(t) = target.get_untracked() { set_active(t) }>
            <p>"Everyone at "{move || target.get().map(|t| t.name)}" is signed out and API tokens stop working. Schedules, reports, integrations and notifications stop, and hosts get no new jobs. A patch job that is running does not reach its remaining hosts."</p>
            <p>"Hosts keep reporting and nothing is deleted. You can resume the customer at any time."</p>
        </ConfirmDialog>
        <DetailPanel open=adding title="Add customer">
            <CreateCustomer on_created=move |t: Tenant| {
                adding.set(false);
                toasts.ok(format!("Added {}. The password must be changed at first sign-in.", t.name));
                reload.update(|n| *n += 1);
            }/>
        </DetailPanel>
        <DetailPanel open=renaming title="Rename customer">
            {move || target.get().map(|customer| view! {
                <RenameCustomer customer on_saved=move |name: String| {
                    renaming.set(false);
                    toasts.ok(format!("Renamed to {name}."));
                    reload.update(|n| *n += 1);
                }/>
            })}
        </DetailPanel>
    }
    .into_any()
}

#[component]
fn CreateCustomer(#[prop(into)] on_created: Callback<Tenant>) -> impl IntoView {
    let name = RwSignal::new(String::new());
    let username = RwSignal::new(String::new());
    let email = RwSignal::new(String::new());
    let password = RwSignal::new(String::new());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        busy.set(true);
        let body = json!({
            "name": name.get_untracked(),
            "admin": {
                "username": username.get_untracked(),
                "email": Some(email.get_untracked()).filter(|e| !e.is_empty()),
                "password": password.get_untracked(),
            },
        });
        spawn_local(async move {
            match api::post::<Tenant, _>("/tenants", &body).await {
                Ok(t) => on_created.run(t),
                Err(e) => err.set(Some(e.message)),
            }
            busy.set(false);
        });
    };
    view! {
        <form class="form-grid" on:submit=submit>
            <ErrorBanner err=err/>
            <label>"Customer name"<input required maxlength="128" autocomplete="off" prop:value=name on:input=move |e| name.set(event_target_value(&e))/></label>
            <p class="muted small">"The first administrator adds the other users and enrolls the hosts of this customer."</p>
            <label>"Administrator user name"<input required autocomplete="off" prop:value=username on:input=move |e| username.set(event_target_value(&e))/></label>
            <label>"Email (optional)"<input type="email" autocomplete="off" prop:value=email on:input=move |e| email.set(event_target_value(&e))/></label>
            <label>"Temporary password (12+ characters)"<input type="password" autocomplete="new-password" required minlength="12"
                prop:value=password on:input=move |e| password.set(event_target_value(&e))/></label>
            <div><button type="submit" disabled=busy>"Add customer"</button></div>
        </form>
    }
}

#[component]
fn RenameCustomer(customer: Tenant, #[prop(into)] on_saved: Callback<String>) -> impl IntoView {
    let id = StoredValue::new(customer.id);
    let name = RwSignal::new(customer.name);
    let err = RwSignal::new(None::<String>);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        err.set(None);
        let body = json!({ "name": name.get_untracked() });
        spawn_local(async move {
            let path = format!("/tenants/{}", id.get_value());
            match api::send::<Tenant, _>("PATCH", &path, Some(&body)).await {
                Ok(t) => on_saved.run(t.name),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <form class="form-grid" on:submit=submit>
            <ErrorBanner err=err/>
            <label>"Customer name"<input required maxlength="128" autocomplete="off" prop:value=name on:input=move |e| name.set(event_target_value(&e))/></label>
            <div><button type="submit">"Save"</button></div>
        </form>
    }
}
