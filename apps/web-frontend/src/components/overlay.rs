//! Dialogs, the side panel, dropdown menus and toasts. Dialogs use the
//! native `<dialog>`, which keeps focus inside and closes on Escape.

use leptos::ev;
use leptos::prelude::*;
use wasm_bindgen::JsCast;

use super::icon::Icon;

/// Keep a native dialog in step with `open`.
fn bind_dialog(node: NodeRef<leptos::html::Dialog>, open: RwSignal<bool>) {
    Effect::new(move || {
        let show = open.get();
        if let Some(d) = node.get() {
            if show && !d.open() {
                let _ = d.show_modal();
            } else if !show && d.open() {
                d.close();
            }
        }
    });
}

/// Asks before an action that destroys or cuts something off.
#[component]
pub fn ConfirmDialog(
    open: RwSignal<bool>,
    #[prop(into)] title: String,
    #[prop(into)] confirm: String,
    #[prop(optional)] danger: bool,
    #[prop(into)] on_confirm: Callback<()>,
    children: ChildrenFn,
) -> impl IntoView {
    let node = NodeRef::new();
    bind_dialog(node, open);
    view! {
        <dialog node_ref=node aria-label=title.clone() on:close=move |_| open.set(false)>
            <h2>{title.clone()}</h2>
            {move || open.get().then(|| children())}
            <div class="dialog-actions">
                <button type="button" class="ghost" on:click=move |_| open.set(false)>"Cancel"</button>
                <button type="button" class=if danger { "danger" } else { "" }
                    on:click=move |_| { open.set(false); on_confirm.run(()); }>{confirm.clone()}</button>
            </div>
        </dialog>
    }
}

/// Side panel for the details of one record. Content is built when opened.
#[component]
pub fn DetailPanel(
    open: RwSignal<bool>,
    #[prop(into)] title: Signal<String>,
    children: ChildrenFn,
) -> impl IntoView {
    let node = NodeRef::new();
    bind_dialog(node, open);
    view! {
        <dialog class="drawer" node_ref=node aria-label=move || title.get() on:close=move |_| open.set(false)>
            <div class="drawer-head">
                <h2>{move || title.get()}</h2>
                <button type="button" class="icon-btn" aria-label="Close" on:click=move |_| open.set(false)><Icon name="x"/></button>
            </div>
            <div class="drawer-body">{move || open.get().then(|| children())}</div>
        </dialog>
    }
}

/// A button that opens a panel. Closes on Escape, on a click outside and
/// when a link inside is followed.
#[component]
pub fn Menu(
    #[prop(into)] label: Signal<String>,
    #[prop(into)] button_class: String,
    trigger: ViewFn,
    #[prop(default = "menu-panel")] panel_class: &'static str,
    /// Runs each time the panel opens.
    #[prop(optional, into)]
    on_open: Option<Callback<()>>,
    children: ChildrenFn,
) -> impl IntoView {
    let open = RwSignal::new(false);
    let root = NodeRef::<leptos::html::Div>::new();
    let click = window_event_listener(ev::click, move |e| {
        if !open.get_untracked() {
            return;
        }
        let target = e
            .target()
            .and_then(|t| t.dyn_into::<web_sys::Element>().ok());
        let inside = root
            .get_untracked()
            .is_some_and(|r| r.contains(target.as_deref()));
        let followed =
            target.is_some_and(|t| t.closest("a[href], [data-close]").ok().flatten().is_some());
        if !inside || followed {
            open.set(false);
        }
    });
    let key = window_event_listener(ev::keydown, move |e| {
        if e.key() == "Escape" && open.get_untracked() {
            open.set(false);
        }
    });
    on_cleanup(move || {
        click.remove();
        key.remove();
    });
    view! {
        <div class="menu" node_ref=root>
            <button type="button" class=button_class aria-label=move || label.get() title=move || label.get()
                aria-expanded=move || open.get().to_string()
                on:click=move |_| {
                    let now = !open.get_untracked();
                    open.set(now);
                    if now && let Some(f) = on_open { f.run(()); }
                }>{trigger.run()}</button>
            {move || open.get().then(|| view! { <div class=panel_class>{children()}</div> })}
        </div>
    }
}

#[derive(Clone, PartialEq)]
struct Toast {
    id: u32,
    ok: bool,
    text: String,
}

/// Short confirmations and failures, shown bottom right.
#[derive(Clone, Copy)]
pub struct Toasts {
    list: RwSignal<Vec<Toast>>,
    next: StoredValue<u32>,
}

impl Toasts {
    pub fn new() -> Self {
        Self {
            list: RwSignal::new(Vec::new()),
            next: StoredValue::new(0),
        }
    }

    pub fn ok(&self, text: impl Into<String>) {
        self.push(true, text.into(), 5);
    }

    pub fn error(&self, text: impl Into<String>) {
        self.push(false, text.into(), 12);
    }

    fn push(&self, ok: bool, text: String, secs: u64) {
        let id = self.next.get_value();
        self.next.set_value(id.wrapping_add(1));
        self.list.update(|l| l.push(Toast { id, ok, text }));
        let list = self.list;
        set_timeout(
            move || {
                let _ = list.try_update(|l| l.retain(|t| t.id != id));
            },
            std::time::Duration::from_secs(secs),
        );
    }
}

pub fn use_toasts() -> Toasts {
    expect_context::<Toasts>()
}

#[component]
pub fn ToastHost() -> impl IntoView {
    let t = use_toasts();
    view! {
        <div class="toasts" role="status" aria-live="polite">
            <For each=move || t.list.get() key=|x| x.id children=move |x| view! {
                <div class=if x.ok { "toast tone-ok" } else { "toast tone-bad" }>
                    <Icon name=if x.ok { "check-circle" } else { "alert" }/>
                    <p>{x.text}</p>
                    <button type="button" class="link" aria-label="Dismiss"
                        on:click=move |_| t.list.update(|l| l.retain(|y| y.id != x.id))><Icon name="x" class="icon sm"/></button>
                </div>
            }/>
        </div>
    }
}
