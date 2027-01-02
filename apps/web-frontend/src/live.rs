//! Live updates: the server says which kind of data changed (never the data
//! itself) and the open page loads it again.
//!
//! The stream is open only while the tab is visible: browsers allow few
//! connections per server over HTTP/1.1. Without a stream the pages fall
//! back to a timer, see [`Live::fallback`].

use leptos::prelude::*;
use std::time::Duration;
use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use web_sys::{EventSource, MessageEvent, VisibilityState};

pub const HOSTS: &str = "hosts";
pub const VULNERABILITIES: &str = "vulnerabilities";
pub const PATCH_JOBS: &str = "patch_jobs";
pub const ALERTS: &str = "alerts";
pub const INTEL: &str = "intel";
pub const INTEGRATIONS: &str = "integrations";
pub const RUNBOOKS: &str = "runbooks";

const TOPICS: [&str; 7] = [
    HOSTS,
    VULNERABILITIES,
    PATCH_JOBS,
    ALERTS,
    INTEL,
    INTEGRATIONS,
    RUNBOOKS,
];

#[derive(Clone, Copy)]
pub struct Live {
    /// Counts the changes of each topic, in the order of `TOPICS`.
    ticks: [RwSignal<u32>; TOPICS.len()],
    pub connected: RwSignal<bool>,
    source: StoredValue<Option<Connection>, LocalStorage>,
    /// Whether a stream was open before.
    greeted: StoredValue<bool>,
}

struct Connection {
    source: EventSource,
    _ready: Closure<dyn FnMut()>,
    _change: Closure<dyn FnMut(MessageEvent)>,
    _error: Closure<dyn FnMut()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.source.set_onerror(None);
        self.source.close();
    }
}

pub fn use_live() -> Live {
    expect_context::<Live>()
}

pub fn visible() -> bool {
    document().visibility_state() == VisibilityState::Visible
}

impl Live {
    /// Open the stream for the lifetime of the calling component.
    pub fn provide() -> Self {
        let live = Live {
            ticks: std::array::from_fn(|_| RwSignal::new(0)),
            connected: RwSignal::new(false),
            source: StoredValue::new_local(None),
            greeted: StoredValue::new(false),
        };
        provide_context(live);
        live.connect();
        let seen = window_event_listener_untyped("visibilitychange", move |_| live.connect());
        // The browser reconnects by itself after an interruption, but gives
        // up when the server refuses or has live updates off.
        let retry = set_interval_with_handle(move || live.connect(), Duration::from_secs(30)).ok();
        on_cleanup(move || {
            seen.remove();
            if let Some(h) = retry {
                h.clear();
            }
            live.disconnect();
        });
        live
    }

    fn disconnect(self) {
        let _ = self.source.try_update_value(Option::take);
        let _ = self.connected.try_set(false);
    }

    /// Match the stream to the visibility of the tab.
    fn connect(self) {
        if !visible() {
            return self.disconnect();
        }
        let alive = self.source.try_with_value(|c| {
            c.as_ref()
                .is_some_and(|c| c.source.ready_state() != EventSource::CLOSED)
        });
        if alive != Some(false) {
            return;
        }
        let Ok(source) = EventSource::new("/api/v1/events") else {
            return;
        };
        let ready = Closure::<dyn FnMut()>::new(move || {
            let _ = self.connected.try_set(true);
            // Changes may have been missed while no stream was open.
            if self.greeted.try_get_value() == Some(true) {
                self.bump(|_| true);
            }
            let _ = self.greeted.try_set_value(true);
        });
        let change = Closure::<dyn FnMut(MessageEvent)>::new(move |e: MessageEvent| {
            let data = e.data().as_string().unwrap_or_default();
            self.bump(|t| data.split(',').any(|x| x == t));
        });
        // Every stream ends after some minutes. Say "off" only when the
        // browser has not reconnected a few seconds later.
        let error = Closure::<dyn FnMut()>::new(move || {
            set_timeout(
                move || {
                    let open = self.source.try_with_value(|c| {
                        c.as_ref()
                            .is_some_and(|c| c.source.ready_state() == EventSource::OPEN)
                    });
                    if open == Some(false) {
                        let _ = self.connected.try_set(false);
                    }
                },
                Duration::from_secs(8),
            );
        });
        let _ = source.add_event_listener_with_callback("ready", ready.as_ref().unchecked_ref());
        let _ = source.add_event_listener_with_callback("change", change.as_ref().unchecked_ref());
        source.set_onerror(Some(error.as_ref().unchecked_ref()));
        self.source.set_value(Some(Connection {
            source,
            _ready: ready,
            _change: change,
            _error: error,
        }));
    }

    fn bump(self, wanted: impl Fn(&str) -> bool) {
        for (tick, topic) in self.ticks.iter().zip(TOPICS) {
            if wanted(topic) {
                let _ = tick.try_update(|n| *n = n.wrapping_add(1));
            }
        }
    }

    /// Run `f` after a change of one of `topics`, at most once in
    /// `min_secs`; the last change is never lost. Waits while the user is
    /// filling in a form or has a menu open.
    pub fn on(self, topics: &'static [&'static str], min_secs: u32, f: impl Fn() + 'static) {
        let gap = f64::from(min_secs) * 1000.0;
        let f = StoredValue::new_local(f);
        let last = StoredValue::new(js_sys::Date::now());
        let timer = StoredValue::new(None::<TimeoutHandle>);
        Effect::new(move |before: Option<()>| {
            for (tick, topic) in self.ticks.iter().zip(TOPICS) {
                if topics.contains(&topic) {
                    tick.track();
                }
            }
            // The page has just loaded its data.
            if before.is_some() && timer.with_value(Option::is_none) {
                let wait = gap - (js_sys::Date::now() - last.get_value());
                run_after(wait, f, last, timer);
            }
        });
        on_cleanup(move || {
            if let Some(Some(h)) = timer.try_get_value() {
                h.clear();
            }
        });
    }

    /// Run `f` every `secs` seconds while there is no live stream.
    pub fn fallback(self, secs: u64, f: impl Fn() + 'static) {
        every(secs, move || {
            if !self.connected.get_untracked() {
                f();
            }
        });
    }
}

/// Run `f` every `secs` seconds while the component is mounted.
pub fn every(secs: u64, f: impl Fn() + 'static) {
    if let Ok(h) = set_interval_with_handle(f, Duration::from_secs(secs)) {
        on_cleanup(move || h.clear());
    }
}

/// Like [`every`], but waits while the user is filling in a form or has a
/// menu or a question open, which a redraw would take away.
pub fn every_idle(secs: u64, f: impl Fn() + 'static) {
    every(secs, move || {
        if !busy() {
            f();
        }
    });
}

fn run_after<F: Fn() + 'static>(
    wait_ms: f64,
    f: StoredValue<F, LocalStorage>,
    last: StoredValue<f64>,
    timer: StoredValue<Option<TimeoutHandle>>,
) {
    let run = move || {
        if timer.try_set_value(None).is_some() {
            return; // The page was closed.
        }
        if busy() {
            return run_after(2000.0, f, last, timer);
        }
        last.set_value(js_sys::Date::now());
        f.with_value(|f| f());
    };
    let wait = Duration::from_millis(wait_ms.max(0.0) as u64);
    timer.set_value(set_timeout_with_handle(run, wait).ok());
}

/// Whether a redraw could take something out of the user's hands.
fn busy() -> bool {
    const HELD: &str = "dialog[open], .menu-panel, #content textarea:focus, #content select:focus, \
        #content input:focus:not([type=search], [type=checkbox])";
    document().query_selector(HELD).ok().flatten().is_some()
}
