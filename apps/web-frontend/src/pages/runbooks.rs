//! Runbooks: the library, the editor of typed steps, and the runs with what
//! each step found. Output of a host is shown as plain text.

use leptos::prelude::*;
use leptos::task::spawn_local;
use leptos_router::components::A;
use leptos_router::hooks::{use_navigate, use_query_map};
use serde_json::{Value, json};

use crate::api;
use crate::app::{ErrorBanner, use_session};
use crate::components::{
    ConfirmDialog, DataTable, DetailPanel, FilterDropdown, Icon, PageHeader, Pager, ago, badge,
    error_box, loading_block, options, table_rows, use_toasts,
};
use crate::live::{self, every, use_live};
use crate::pages::short_time;
use crate::types::{Host, HostDetail, HostServices, Page, Runbook, RunbookRun, RunbookVersion};

const PAGE: i64 = 25;
const MAX_STEPS: usize = 10;
/// Stands where a run names its service.
const SERVICE: &str = "{service}";

const STATUSES: &[(&str, &str)] = &[
    ("", "All"),
    ("open", "Waiting and running"),
    ("requested", "Waits for approval"),
    ("completed", "Completed"),
    ("failed", "Failed"),
    ("rejected", "Rejected"),
    ("cancelled", "Cancelled"),
    ("expired", "Not decided in time"),
];

const KINDS: &[(&str, &str)] = &[
    ("service_status", "Show the state of a service"),
    ("service_log", "Read the log of a service"),
    ("top_processes", "List the busiest processes"),
    ("disk_usage", "Measure the largest directories"),
    ("test_config", "Test a configuration"),
    ("restart_service", "Restart a service"),
    ("turn_off_service", "Turn off a failed service"),
    ("turn_on_service", "Turn on a service"),
    ("clean_package_cache", "Delete downloaded packages"),
    ("trim_journal", "Shorten the system log to 500 MB"),
    ("sync_clock", "Set the clock right"),
    ("check_service", "Check that a service runs"),
    ("check_port", "Check that a port answers"),
];

const DIRECTORIES: &[&str] = &[
    "/var",
    "/var/log",
    "/var/lib",
    "/var/cache",
    "/home",
    "/opt",
    "/srv",
    "/usr",
];

const PROGRAMS: &[(&str, &str)] = &[
    ("nginx", "Nginx"),
    ("apache", "Apache"),
    ("haproxy", "HAProxy"),
    ("php_fpm", "PHP-FPM"),
    ("sshd", "SSH server"),
];

/// The steps that change a host.
const CHANGES: &[&str] = &[
    "restart_service",
    "turn_off_service",
    "turn_on_service",
    "clean_package_cache",
    "trim_journal",
    "sync_clock",
];

fn changes(step: &Value) -> bool {
    step["step"].as_str().is_some_and(|s| CHANGES.contains(&s))
}

/// What to know before the steps are approved.
pub fn warning(steps: &[Value]) -> String {
    let has = |kind: &str| steps.iter().any(|s| s["step"] == kind);
    let mut all = vec![];
    if has("restart_service") {
        all.push("A restart interrupts the service for a moment and cannot be undone.");
    }
    if has("turn_off_service") {
        all.push("What needs this service will not work until it is turned on again, with the runbook \"Turn on a service\".");
    }
    if has("turn_on_service") {
        all.push("The service then also starts with the host.");
    }
    if has("trim_journal") {
        all.push("Deleted log lines cannot be brought back.");
    }
    if has("sync_clock") {
        all.push("The time of the host can jump.");
    }
    all.join(" ")
}

fn label<'a>(list: &'a [(&str, &str)], key: &'a str) -> &'a str {
    list.iter().find(|(k, _)| *k == key).map_or(key, |(_, l)| l)
}

/// What a step does, in words.
fn describe(step: &Value) -> String {
    let service = |v: &Value| match v.as_str() {
        Some(SERVICE) => "the chosen service".to_owned(),
        Some(s) => s.to_owned(),
        None => "?".into(),
    };
    let s = service(&step["service"]);
    match step["step"].as_str().unwrap_or_default() {
        "service_status" => format!("Show the state of {s}"),
        "service_log" => format!("Read the last {} log lines of {s}", step["lines"]),
        "top_processes" => "List the busiest processes".into(),
        "disk_usage" => format!(
            "Measure the largest directories in {}",
            step["directory"].as_str().unwrap_or("?")
        ),
        "test_config" => format!(
            "Test the configuration of {}",
            label(PROGRAMS, step["program"].as_str().unwrap_or("?"))
        ),
        "restart_service" => format!("Restart {s}"),
        "turn_off_service" => format!("Turn off {s}, unless it runs"),
        "turn_on_service" => format!("Turn on {s}, now and with the host"),
        "clean_package_cache" => "Delete downloaded packages".into(),
        "trim_journal" => "Delete the oldest lines of the system log until 500 MB are left".into(),
        "sync_clock" => {
            "Turn on the synchronization of the clock and wait for a time server".into()
        }
        "check" => match &step["check"] {
            c if c["kind"] == "port" => format!("Check that port {} answers", c["port"]),
            c => format!("Check that {} runs", service(&c["name"])),
        },
        other => format!("Unknown step {other}"),
    }
}

/// The steps with the service that a run would use.
fn with_service(steps: &[Value], service: &str) -> Vec<Value> {
    fn fill(v: &mut Value, service: &str) {
        match v {
            Value::String(s) if s == SERVICE => service.clone_into(s),
            Value::Object(o) => o.values_mut().for_each(|v| fill(v, service)),
            _ => {}
        }
    }
    let mut steps = steps.to_vec();
    if !service.is_empty() {
        steps.iter_mut().for_each(|s| fill(s, service));
    }
    steps
}

pub fn step_list(steps: &[Value]) -> impl IntoView + use<> {
    let items = steps.iter().map(|s| {
        let changes = changes(s);
        view! { <li>{describe(s)}{changes.then(|| view! { " "{badge("badge warn", "Changes the host")} })}</li> }
    });
    view! { <ol>{items.collect_view()}</ol> }
}

/// The steps of a run with what the host found so far.
pub fn step_results(r: &RunbookRun) -> AnyView {
    let finished = matches!(r.status.as_str(), "completed" | "failed");
    let steps = r
            .steps
            .iter()
            .enumerate()
            .map(|(i, step)| {
                let found = r.results.get(i);
                let mark = match found.map(|f| f["ok"] == true) {
                    Some(true) => badge("badge ok", "Worked"),
                    Some(false) => badge("badge bad", "Failed"),
                    None if finished => badge("badge", "Not carried out"),
                    None if changes(step) => badge("badge warn", "Changes the host"),
                    None => ().into_any(),
                };
                let text = |key: &str| found.and_then(|f| f[key].as_str()).map(str::to_owned);
                let output = text("output").filter(|o| !o.is_empty());
                view! {
                    <li>{describe(step)}" "{mark}
                        {text("detail").map(|d| view! { <div class="muted small">{d}</div> })}
                        {output.map(|o| view! { <details class="table-view" open=r.steps.len() < 3>
                            <summary>{match o.lines().count() { 1 => "Output, 1 line".to_owned(), n => format!("Output, {n} lines") }}</summary>
                            <pre class="log" tabindex="0"><code>{o}</code></pre></details> })}</li>
                }
            })
            .collect_view();
    view! { <ol>{steps}</ol> }.into_any()
}

pub fn status_badge(status: &str) -> AnyView {
    match status {
        "requested" => badge("badge warn", "Waits for approval"),
        "queued" => badge("badge", "Waits for the host"),
        "running" => badge("badge", "Running"),
        "completed" => badge("badge ok", "Completed"),
        "failed" => badge("badge bad", "Failed"),
        "rejected" => badge("badge", "Rejected"),
        "cancelled" => badge("badge", "Cancelled"),
        _ => badge("badge", "Not decided in time"),
    }
}

pub fn is_open(status: &str) -> bool {
    matches!(status, "requested" | "queued" | "running")
}

#[component]
fn Tabs() -> impl IntoView {
    view! {
        <nav class="tabs" aria-label="Runbooks">
            <A href="/runbooks" exact=true attr:class="tab">"Library"</A>
            <A href="/runbooks/runs" attr:class="tab">"Runs"</A>
        </nav>
    }
}

/// Where a run is prepared. Opening the address starts nothing.
pub fn run_href(host: Option<&str>, runbook: Option<&str>, service: Option<&str>) -> String {
    let query: Vec<String> = [("host", host), ("runbook", runbook), ("service", service)]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| format!("{k}={}", api::enc(v))))
        .collect();
    format!("/runbooks?{}", query.join("&"))
}

// ----------------------------------------------------------------- library

#[component]
pub fn RunbooksPage() -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let (can_write, can_run) = (session.can("runbooks.write"), session.can("runbooks.run"));
    let reload = RwSignal::new(0u32);
    let list = LocalResource::new(move || {
        reload.track();
        async { api::get::<Vec<Runbook>>("/runbooks").await }
    });
    let query = use_query_map();
    let of = move |key: &'static str| {
        query
            .with_untracked(|q| q.get(key))
            .filter(|v| !v.is_empty())
    };
    let shown = RwSignal::new(None::<Runbook>);
    let details = RwSignal::new(false);
    let form = RwSignal::new(false);
    // The runbook to edit, or to begin a copy with.
    let editing = RwSignal::new(None::<Runbook>);
    let deleting = RwSignal::new(false);
    let running = RwSignal::new(false);
    let wanted = RwSignal::new(of("runbook"));
    if can_run && (of("host").is_some() || of("runbook").is_some()) {
        running.set(true);
    }
    let remove = move |()| {
        let Some(r) = shown.get_untracked() else {
            return;
        };
        spawn_local(async move {
            match api::delete(&format!("/runbooks/{}", api::enc(&r.id))).await {
                Ok(()) => toasts.ok(format!("Deleted {}.", r.name)),
                Err(e) => toasts.error(e.message),
            }
            reload.update(|n| *n += 1);
        });
    };
    let edit = move |r: Option<Runbook>| {
        details.set(false);
        editing.set(r);
        form.set(true);
    };
    view! {
        <PageHeader title="Runbooks" subtitle="Fixed steps that a host carries out: read a log, test a configuration, restart a service or turn it off. There is no step for a command.">
            <Show when=move || can_write>
                <button type="button" class="ghost" on:click=move |_| edit(None)><Icon name="plus" class="icon sm"/>"Add runbook"</button>
            </Show>
            <Show when=move || can_run>
                <button type="button" on:click=move |_| { wanted.set(None); running.set(true); }><Icon name="play" class="icon sm"/>"Run runbook"</button>
            </Show>
        </PageHeader>
        <Tabs/>
        <DataTable label="Runbooks">
            <thead><tr><th scope="col">"Runbook"</th><th scope="col" class="hide-sm">"Effect"</th>
                <th scope="col" class="num hide-sm">"Steps"</th><th scope="col" class="hide-md">"Changed"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || table_rows(list.get(), 5, "No runbooks.", move |r| {
                    let (open, run) = (r.clone(), r.id.clone());
                    let (open_label, run_label) = (format!("Details of {}", r.name), format!("Run {}", r.name));
                    view! {
                        <tr>
                            <td class="desc"><strong>{r.name.clone()}</strong><div class="muted small">{r.description.clone()}</div></td>
                            <td class="hide-sm">{if r.changes_host { badge("badge warn", "Changes the host") } else { badge("badge", "Only reads") }}</td>
                            <td class="num hide-sm">{r.steps.len()}</td>
                            <td class="hide-md">{match r.updated_at.clone() {
                                Some(t) => view! { {ago(Some(&t))}<div class="muted small">{format!("Version {} by {}", r.version, r.updater_name.clone().unwrap_or_default())}</div> }.into_any(),
                                None => view! { <span class="muted">"Built in"</span> }.into_any(),
                            }}</td>
                            <td class="right nowrap">
                                <button type="button" class="ghost small" aria-label=open_label on:click=move |_| { shown.set(Some(open.clone())); details.set(true); }>"Details"</button>
                                {can_run.then(|| view! { " "
                                    <button type="button" class="ghost small" aria-label=run_label on:click=move |_| { wanted.set(Some(run.clone())); running.set(true); }>"Run"</button> })}
                            </td>
                        </tr>
                    }
                })}
            </tbody>
        </DataTable>
        <DetailPanel open=details title=Signal::derive(move || shown.get().map(|r| r.name).unwrap_or_default())>
            {move || shown.get().map(|r| {
                let row = StoredValue::new(r.clone());
                view! {
                    <p class="pre-wrap">{r.description.clone()}</p>
                    <h3>"Steps"</h3>
                    {step_list(&r.steps)}
                    <p class="muted small">"A step that changes, tests or checks something ends the run when it fails."</p>
                    {can_write.then(|| view! {
                        <div class="form-row">
                            {(!r.builtin).then(|| view! {
                                <button type="button" on:click=move |_| edit(Some(row.get_value()))>"Edit"</button>
                            })}
                            <button type="button" class="ghost" on:click=move |_| edit(Some(copy_of(&row.get_value())))>"Make a copy"</button>
                            {(!r.builtin).then(|| view! {
                                <button type="button" class="ghost" on:click=move |_| { details.set(false); deleting.set(true); }>"Delete"</button>
                            })}
                        </div>
                    })}
                    {(!r.builtin).then(|| view! { <Versions id=r.id.clone()/> })}
                }
            })}
        </DetailPanel>
        <ConfirmDialog open=deleting title="Delete this runbook?" confirm="Delete runbook" danger=true on_confirm=remove>
            <p>{move || shown.get().map(|r| r.name)}" and its versions are deleted. Its runs stay."</p>
        </ConfirmDialog>
        <DetailPanel open=form title=Signal::derive(move || match editing.get() {
            Some(r) if !r.id.is_empty() => "Edit runbook".to_owned(),
            _ => "Add runbook".to_owned(),
        })>
            {move || form.get().then(|| view! {
                <RunbookForm runbook=editing.get_untracked() on_saved=move |r: Runbook| {
                    form.set(false);
                    toasts.ok(format!("Saved version {} of {}.", r.version, r.name));
                    reload.update(|n| *n += 1);
                }/>
            })}
        </DetailPanel>
        <DetailPanel open=running title="Run runbook">
            {move || running.get().then(|| view! {
                <RunForm host=of("host") runbook=wanted.get_untracked() service=of("service")/>
            })}
        </DetailPanel>
    }
}

/// A new runbook with the same steps. Without an id it is created.
fn copy_of(r: &Runbook) -> Runbook {
    Runbook {
        id: String::new(),
        name: format!("{} (copy)", r.name).chars().take(100).collect(),
        builtin: false,
        ..r.clone()
    }
}

#[component]
fn Versions(id: String) -> impl IntoView {
    let list = LocalResource::new(move || {
        let url = format!("/runbooks/{}/versions", api::enc(&id));
        async move { api::get::<Vec<RunbookVersion>>(&url).await }
    });
    view! {
        <h3>"Versions"</h3>
        {move || match list.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(all)) => all.into_iter().map(|v| view! {
                <details class="table-view">
                    <summary>{format!("Version {}, {} UTC, {}", v.version, short_time(&v.created_at), v.author_name)}</summary>
                    <p><strong>{v.name}</strong></p>
                    {step_list(&v.steps)}
                </details>
            }).collect_view().into_any(),
        }}
    }
}

/// One step while it is edited: the fields of every kind.
#[derive(Clone, Copy)]
struct Draft {
    key: usize,
    kind: RwSignal<String>,
    service: RwSignal<String>,
    lines: RwSignal<String>,
    directory: RwSignal<String>,
    program: RwSignal<String>,
    port: RwSignal<String>,
}

impl Draft {
    fn new(key: usize, step: &Value) -> Self {
        let check = &step["check"];
        let kind = match step["step"].as_str() {
            Some("check") if check["kind"] == "port" => "check_port",
            Some("check") => "check_service",
            Some(k) => k,
            None => "service_log",
        };
        let service = step["service"].as_str().or(check["name"].as_str());
        let number = |v: &Value, default: &str| {
            RwSignal::new(v.as_u64().map_or(default.to_owned(), |n| n.to_string()))
        };
        let text = |v: &Value, default: &str| RwSignal::new(v.as_str().unwrap_or(default).into());
        Draft {
            key,
            kind: RwSignal::new(kind.into()),
            // Empty in the form: chosen for each run.
            service: RwSignal::new(service.filter(|s| *s != SERVICE).unwrap_or_default().into()),
            lines: number(&step["lines"], "100"),
            directory: text(&step["directory"], "/var"),
            program: text(&step["program"], "nginx"),
            port: number(&check["port"], "443"),
        }
    }

    fn step(&self) -> Value {
        let kind = self.kind.get_untracked();
        let number = |s: RwSignal<String>| s.get_untracked().trim().parse::<u16>().ok();
        let service = self.service.get_untracked();
        let service = match service.trim() {
            "" => SERVICE,
            s => s,
        };
        match kind.as_str() {
            "service_log" => {
                json!({ "step": kind, "service": service, "lines": number(self.lines) })
            }
            "top_processes" | "clean_package_cache" | "trim_journal" | "sync_clock" => {
                json!({ "step": kind })
            }
            "disk_usage" => json!({ "step": kind, "directory": self.directory.get_untracked() }),
            "test_config" => json!({ "step": kind, "program": self.program.get_untracked() }),
            "check_service" => {
                json!({ "step": "check", "check": { "kind": "service", "name": service } })
            }
            "check_port" => {
                json!({ "step": "check", "check": { "kind": "port", "port": number(self.port) } })
            }
            _ => json!({ "step": kind, "service": service }),
        }
    }
}

#[component]
fn RunbookForm(
    runbook: Option<Runbook>,
    #[prop(into)] on_saved: Callback<Runbook>,
) -> impl IntoView {
    let (id, version) = runbook
        .as_ref()
        .filter(|r| !r.id.is_empty())
        .map(|r| (r.id.clone(), r.version))
        .unzip();
    let id = StoredValue::new(id);
    let of = |f: fn(&Runbook) -> &String| {
        RwSignal::new(runbook.as_ref().map(f).cloned().unwrap_or_default())
    };
    let name = of(|r| &r.name);
    let description = of(|r| &r.description);
    let first = match &runbook {
        Some(r) => r.steps.clone(),
        None => vec![json!({})],
    };
    let next = StoredValue::new(first.len());
    let steps = RwSignal::new(
        first
            .iter()
            .enumerate()
            .map(|(i, s)| Draft::new(i, s))
            .collect::<Vec<_>>(),
    );
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        if busy.get_untracked() {
            return;
        }
        err.set(None);
        let steps: Vec<Value> = steps.with_untracked(|s| s.iter().map(Draft::step).collect());
        let body = json!({
            "name": name.get_untracked().trim(), "description": description.get_untracked().trim(),
            "steps": steps, "version": version,
        });
        busy.set(true);
        spawn_local(async move {
            let r = match id.get_value() {
                Some(id) => {
                    let path = format!("/runbooks/{}", api::enc(&id));
                    api::send::<Runbook, _>("PUT", &path, Some(&body)).await
                }
                None => api::post::<Runbook, _>("/runbooks", &body).await,
            };
            busy.set(false);
            match r {
                Ok(r) => on_saved.run(r),
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let place = move |key: usize| steps.with(|s| s.iter().position(|d| d.key == key).unwrap_or(0));
    let row = move |d: Draft| {
        let is =
            move |kinds: &'static [&'static str]| move || kinds.contains(&d.kind.get().as_str());
        let key = d.key;
        let title = move || format!("Step {}", place(key) + 1);
        view! {
            <fieldset class="form-grid"><legend>{title}</legend>
                <label>"What to do"
                    <select prop:value=move || d.kind.get() on:change=move |e| d.kind.set(event_target_value(&e))>
                        {KINDS.iter().map(|(k, l)| view! { <option value=*k selected=move || d.kind.get() == *k>{*l}</option> }).collect_view()}
                    </select></label>
                <Show when=is(&["service_status", "service_log", "restart_service", "turn_off_service", "turn_on_service", "check_service"])>
                    <label>"Service (empty: chosen for each run)"
                        <input maxlength="200" placeholder="nginx" prop:value=move || d.service.get()
                            on:input=move |e| d.service.set(event_target_value(&e))/></label>
                </Show>
                <Show when=is(&["service_log"])>
                    <label>"Lines"<input type="number" min="1" max="500" required prop:value=move || d.lines.get()
                        on:input=move |e| d.lines.set(event_target_value(&e))/></label>
                </Show>
                <Show when=is(&["disk_usage"])>
                    <label>"Directory"
                        <select prop:value=move || d.directory.get() on:change=move |e| d.directory.set(event_target_value(&e))>
                            {DIRECTORIES.iter().map(|x| view! { <option value=*x selected=move || d.directory.get() == *x>{*x}</option> }).collect_view()}
                        </select></label>
                </Show>
                <Show when=is(&["test_config"])>
                    <label>"Program"
                        <select prop:value=move || d.program.get() on:change=move |e| d.program.set(event_target_value(&e))>
                            {PROGRAMS.iter().map(|(k, l)| view! { <option value=*k selected=move || d.program.get() == *k>{*l}</option> }).collect_view()}
                        </select></label>
                </Show>
                <Show when=is(&["check_port"])>
                    <label>"Port on the host"<input type="number" min="1" max="65535" required prop:value=move || d.port.get()
                        on:input=move |e| d.port.set(event_target_value(&e))/></label>
                </Show>
                <div class="form-row">
                    <button type="button" class="ghost small" disabled=move || place(key) == 0
                        on:click=move |_| steps.update(|s| if let Some(i) = s.iter().position(|d| d.key == key).filter(|i| *i > 0) { s.swap(i, i - 1); })>"Move up"</button>
                    <button type="button" class="ghost small" disabled=move || steps.with(Vec::len) < 2
                        on:click=move |_| steps.update(|s| s.retain(|d| d.key != key))>"Remove"</button>
                </div>
            </fieldset>
        }
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            <label>"Name"<input required maxlength="100" prop:value=move || name.get()
                on:input=move |e| name.set(event_target_value(&e))/></label>
            <label>"What it is for (optional)"<textarea rows="2" maxlength="1000" prop:value=move || description.get()
                on:input=move |e| description.set(event_target_value(&e))></textarea></label>
            <For each=move || steps.get() key=|d| d.key children=row/>
            <div class="form-row">
                <button type="button" class="ghost" disabled=move || { steps.with(Vec::len) >= MAX_STEPS }
                    on:click=move |_| {
                        let key = next.get_value();
                        next.set_value(key + 1);
                        steps.update(|s| s.push(Draft::new(key, &json!({}))));
                    }><Icon name="plus" class="icon sm"/>"Add step"</button>
            </div>
            <p class="muted small">"Runs that already wait for approval keep the steps of their version."</p>
            <div class="form-row"><button type="submit" disabled=move || busy.get()>"Save"</button></div>
        </form>
    }
}

/// Choose a host and a runbook, see every step, then run it or ask for it.
#[component]
fn RunForm(
    host: Option<String>,
    runbook: Option<String>,
    service: Option<String>,
) -> impl IntoView {
    let navigate = use_navigate();
    let toasts = use_toasts();
    let fixed = StoredValue::new(host.clone());
    let host = RwSignal::new(host.unwrap_or_default());
    let picked = RwSignal::new(runbook.unwrap_or_default());
    let service = RwSignal::new(service.unwrap_or_default());
    let note = RwSignal::new(String::new());
    let search = RwSignal::new(String::new());
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let books = LocalResource::new(|| async { api::get::<Vec<Runbook>>("/runbooks").await });
    let hosts = LocalResource::new(move || {
        let url = format!(
            "/hosts?limit=50&sort=hostname&search={}",
            api::enc(search.get().trim())
        );
        async move {
            match fixed.get_value() {
                Some(id) => api::get::<HostDetail>(&format!("/hosts/{}", api::enc(&id)))
                    .await
                    .map(|d| vec![d.host]),
                None => api::get::<Page<Host>>(&url).await.map(|p| p.items),
            }
        }
    });
    // Names to choose from; without the permission the name is typed.
    let services = LocalResource::new(move || {
        let id = host.get();
        async move {
            if id.is_empty() {
                return vec![];
            }
            api::get::<HostServices>(&format!("/hosts/{}/services", api::enc(&id)))
                .await
                .map(|s| s.services)
                .unwrap_or_default()
        }
    });
    let book = Memo::new(move |_| {
        let id = picked.get();
        books.with(|b| match b {
            Some(Ok(b)) => b.iter().find(|b| b.id == id).cloned(),
            _ => None,
        })
    });
    let submit = move |ev: leptos::ev::SubmitEvent| {
        ev.prevent_default();
        let Some(b) = book.get_untracked().filter(|_| !busy.get_untracked()) else {
            return;
        };
        err.set(None);
        busy.set(true);
        let service = service.get_untracked();
        let body = json!({
            "agent_id": host.get_untracked(), "runbook_id": b.id, "version": b.version,
            "service": b.needs_service.then(|| service.trim()), "note": note.get_untracked().trim(),
        });
        let navigate = navigate.clone();
        spawn_local(async move {
            let r = api::post::<RunbookRun, _>("/runbook-runs", &body).await;
            busy.set(false);
            match r {
                Ok(r) => {
                    toasts.ok(match (r.status.as_str(), r.changes_host) {
                        ("requested", _) => "Requested. Someone else has to approve it.",
                        (_, true) => "Approved by a policy. The host starts when it checks in.",
                        _ => "Started. The host begins when it checks in.",
                    });
                    navigate(
                        &format!("/runbooks/runs?run={}", api::enc(&r.id)),
                        Default::default(),
                    );
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    view! {
        <ErrorBanner err=err/>
        <form on:submit=submit class="form-grid" autocomplete="off">
            {fixed.get_value().is_none().then(|| view! {
                <label>"Find host"<input type="search" maxlength="100" placeholder="Name or address" prop:value=move || search.get()
                    on:input=move |e| search.set(event_target_value(&e))/></label>
            })}
            {move || match hosts.get() {
                Some(Err(e)) => error_box(&e),
                _ => ().into_any(),
            }}
            <label>"Host"
                <select required prop:value=move || { hosts.track(); host.get() } on:change=move |e| host.set(event_target_value(&e))>
                    <option value="">"Choose a host"</option>
                    {move || hosts.get().and_then(Result::ok).unwrap_or_default().into_iter().map(|h| {
                        let id = h.id.clone();
                        let name = if h.online { h.hostname } else { format!("{} (offline)", h.hostname) };
                        view! { <option value=h.id selected=move || host.get() == id>{name}</option> }
                    }).collect_view()}
                </select></label>
            <label>"Runbook"
                <select required prop:value=move || { books.track(); picked.get() } on:change=move |e| picked.set(event_target_value(&e))>
                    <option value="">"Choose a runbook"</option>
                    {move || books.get().and_then(Result::ok).unwrap_or_default().into_iter().map(|b| {
                        let id = b.id.clone();
                        view! { <option value=b.id selected=move || picked.get() == id>{b.name}</option> }
                    }).collect_view()}
                </select></label>
            <Show when=move || book.get().is_some_and(|b| b.needs_service)>
                <label>"Service"
                    <input required maxlength="200" list="run-services" placeholder="nginx" prop:value=move || service.get()
                        on:input=move |e| service.set(event_target_value(&e))/></label>
                <datalist id="run-services">
                    {move || services.get().unwrap_or_default().into_iter().map(|s| view! { <option value=s.name></option> }).collect_view()}
                </datalist>
            </Show>
            {move || book.get().map(|b| view! {
                <div>
                    <h3>"What the host will do"</h3>
                    {step_list(&with_service(&b.steps, service.get().trim()))}
                </div>
                <p class="muted small">{if b.changes_host {
                    let who = if b.steps.iter().any(|s| s["step"] != "restart_service" && changes(s)) {
                        "A second person has to approve it first."
                    } else {
                        "A second person or a policy has to approve it first."
                    };
                    format!("{who} {}", warning(&b.steps))
                } else {
                    "It only reads, so it starts without an approval. What it prints, such as log lines, is stored on the server; passwords and tokens are removed as far as they can be recognised.".to_owned()
                }}</p>
            })}
            <label>"Note (optional)"<textarea rows="2" maxlength="1000" prop:value=move || note.get()
                on:input=move |e| note.set(event_target_value(&e))></textarea></label>
            <div class="form-row"><button type="submit" disabled=move || busy.get()>{move || {
                if book.get().is_some_and(|b| b.changes_host) { "Request" } else { "Run" }
            }}</button></div>
        </form>
    }
}

// -------------------------------------------------------------------- runs

#[component]
pub fn RunbookRunsPage() -> impl IntoView {
    let query = use_query_map();
    let navigate = use_navigate();
    let reload = RwSignal::new(0u32);
    let status = RwSignal::new(String::new());
    let offset = RwSignal::new(0i64);
    let host = Memo::new(move |_| query.with(|q| q.get("host")).filter(|h| !h.is_empty()));
    let live = use_live();
    live.on(&[live::RUNBOOKS], 2, move || reload.update(|n| *n += 1));
    live.fallback(10, move || reload.update(|n| *n += 1));
    let list = LocalResource::new(move || {
        reload.track();
        let mut url = format!("/runbook-runs?limit={PAGE}&offset={}", offset.get());
        for (key, value) in [("status", Some(status.get())), ("agent_id", host.get())] {
            if let Some(v) = value.filter(|v| !v.is_empty()) {
                url.push_str(&format!("&{key}={}", api::enc(&v)));
            }
        }
        async move { api::get::<Page<RunbookRun>>(&url).await }
    });
    let total = Signal::derive(move || list.get().and_then(Result::ok).map_or(0, |p| p.total));
    // The open run is part of the address, so that it can be linked to.
    let shown = Memo::new(move |_| query.with(|q| q.get("run")).filter(|r| !r.is_empty()));
    let panel = RwSignal::new(shown.get_untracked().is_some());
    Effect::new(move |_| {
        if shown.get().is_some() {
            panel.set(true);
        }
    });
    let show = move |run: Option<&str>| {
        let query: Vec<String> = [("host", host.get_untracked().as_deref()), ("run", run)]
            .into_iter()
            .filter_map(|(k, v)| v.map(|v| format!("{k}={}", api::enc(v))))
            .collect();
        let options = leptos_router::NavigateOptions {
            replace: true,
            scroll: false,
            ..Default::default()
        };
        navigate(&format!("/runbooks/runs?{}", query.join("&")), options);
    };
    let close = show.clone();
    Effect::new(move |before: Option<bool>| {
        let now = panel.get();
        if before == Some(true) && !now && shown.get_untracked().is_some() {
            close(None);
        }
        now
    });
    view! {
        <PageHeader title="Runbook runs" subtitle="What was run on which host, who approved it, and what each step found."/>
        <Tabs/>
        <div class="toolbar">
            <FilterDropdown label="Status" value=status offset=offset options=options(STATUSES)/>
            {move || host.get().map(|_| view! { <a class="button ghost small" href="/runbooks/runs">"Show all hosts"</a> })}
        </div>
        <DataTable label="Runbook runs" footer=view! { <Pager total=total offset=offset limit=PAGE/> }.into_any()>
            <thead><tr><th scope="col">"Host"</th><th scope="col">"Runbook"</th><th scope="col">"Status"</th>
                <th scope="col" class="hide-md">"Requested"</th>
                <th scope="col"><span class="sr-only">"Actions"</span></th></tr></thead>
            <tbody>
                {move || {
                    let show = show.clone();
                    table_rows(list.get().map(|r| r.map(|p| p.items)), 5, "No runs match this filter.", move |r| {
                        let show = show.clone();
                        let id = r.id.clone();
                        let label = format!("Details of {} on {}", r.name, r.hostname);
                        view! {
                            <tr>
                                <td><a href=format!("/hosts/{}", api::enc(&r.agent_id))>{r.hostname.clone()}</a></td>
                                <td class="desc">{r.name.clone()}{r.error.clone().map(|e| view! { <div class="muted small hide-sm">{e}</div> })}</td>
                                <td>{status_badge(&r.status)}</td>
                                <td class="hide-md">{ago(Some(&r.requested_at))}<div class="muted small">{r.requester_name.clone()}</div></td>
                                <td class="right"><button type="button" class="ghost small" aria-label=label on:click=move |_| show(Some(&id))>
                                    {if r.status == "requested" { "Review" } else { "Details" }}</button></td>
                            </tr>
                        }
                    })
                }}
            </tbody>
        </DataTable>
        <DetailPanel open=panel title="Runbook run">
            {move || shown.get().map(|id| view! { <RunDetails id=id on_change=move |()| reload.update(|n| *n += 1)/> })}
        </DetailPanel>
    }
}

#[component]
fn RunDetails(id: String, #[prop(into)] on_change: Callback<()>) -> impl IntoView {
    let session = use_session();
    let toasts = use_toasts();
    let (can_run, can_approve) = (session.can("runbooks.run"), session.can("runbooks.approve"));
    let id = StoredValue::new(id);
    let err = RwSignal::new(None::<String>);
    let busy = RwSignal::new(false);
    let run = RwSignal::new(None::<Result<RunbookRun, api::ApiError>>);
    let load = move || {
        spawn_local(async move {
            let new =
                api::get::<RunbookRun>(&format!("/runbook-runs/{}", api::enc(&id.get_value())))
                    .await;
            // Written only when it differs, so that open output stays open.
            let same =
                run.try_with_untracked(|old| matches!((old, &new), (Some(Ok(a)), Ok(b)) if a == b));
            if same == Some(false) {
                run.set(Some(new));
            }
        });
    };
    load();
    // A list does not reload behind an open panel, so it follows its run.
    every(3, move || {
        if run.with_untracked(|r| matches!(r, Some(Ok(r)) if is_open(&r.status))) {
            load();
        }
    });
    let act = move |action: &'static str, done: &'static str| {
        err.set(None);
        busy.set(true);
        spawn_local(async move {
            let path = format!("/runbook-runs/{}/{action}", api::enc(&id.get_value()));
            let r = api::post::<RunbookRun, _>(&path, &json!({})).await;
            busy.set(false);
            match r {
                Ok(r) => {
                    toasts.ok(done);
                    run.set(Some(Ok(r)));
                    on_change.run(());
                }
                Err(e) => err.set(Some(e.message)),
            }
        });
    };
    let body = move |r: RunbookRun| {
        let requested = r.status == "requested";
        let decide = r.can_decide;
        view! {
            <p>{status_badge(&r.status)}</p>
            <dl>
                <dt>"Host"</dt><dd><a href=format!("/hosts/{}", api::enc(&r.agent_id))>{r.hostname.clone()}</a></dd>
                <dt>"Runbook"</dt><dd>{format!("{}, version {}", r.name, r.version)}</dd>
                <dt>"Requested"</dt><dd>{format!("{} UTC by {}", short_time(&r.requested_at), r.requester_name)}</dd>
                {r.decided_at.as_deref().zip(r.decider_name.clone()).map(|(t, n)| view! {
                    <dt>"Decided"</dt><dd>{format!("{} UTC by {n}", short_time(t))}</dd>
                })}
                {r.finished_at.as_deref().map(|t| view! { <dt>"Finished"</dt><dd>{short_time(t)}" UTC"</dd> })}
                {r.note.clone().map(|n| view! { <dt>"Note"</dt><dd class="pre-wrap">{n}</dd> })}
            </dl>
            {(requested && r.risk == "high").then(|| view! { <p>{badge("badge warn", "High risk")}</p> })}
            {r.policy_note.clone().filter(|_| requested).map(|n| view! { <p class="muted small">{n}</p> })}
            {r.error.clone().map(|e| view! { <div class="notice warn">{e}</div> })}
            <h3>"Steps"</h3>
            {step_results(&r)}
            {r.output_deleted.then(|| view! { <p class="muted small">"The output was deleted after its retention time."</p> })}
            {(requested && can_approve && !decide).then(|| view! { <p class="muted small">"You asked for this run, so a second person has to decide."</p> })}
            {decide.then(|| view! {
                <p class="muted small">{format!("After the approval the host carries out these steps as soon as it checks in. {} The approval is valid for an hour.", warning(&r.steps))}</p>
            })}
            <div class="form-row">
                {decide.then(|| view! {
                    <button type="button" disabled=move || busy.get()
                        on:click=move |_| act("approve", "Approved. The host starts when it checks in.")>"Approve"</button>
                    <button type="button" class="ghost" disabled=move || busy.get()
                        on:click=move |_| act("reject", "Rejected.")>"Reject"</button>
                })}
                {(can_run && matches!(r.status.as_str(), "requested" | "queued")).then(|| view! {
                    <button type="button" class="ghost" disabled=move || busy.get()
                        on:click=move |_| act("cancel", "Cancelled.")>"Cancel run"</button>
                })}
            </div>
        }
    };
    view! {
        <ErrorBanner err=err/>
        {move || match run.get() {
            None => loading_block(),
            Some(Err(e)) => error_box(&e),
            Some(Ok(r)) => body(r).into_any(),
        }}
    }
}
