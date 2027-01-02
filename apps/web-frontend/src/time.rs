//! Times in the zone and format of the installation, whatever the browser
//! uses. Set with the session, before any page is drawn.

use std::cell::RefCell;

use js_sys::{Array, Date, Function, Intl, Object, Reflect};
use wasm_bindgen::{JsCast, JsValue};

use crate::components::{epoch_ms, now_ms};
use crate::types::TimeDisplay;

/// Zones of Indonesia, offered first, with their short names.
pub const NEAR: &[(&str, &str)] = &[
    ("Asia/Jakarta", "WIB"),
    ("Asia/Makassar", "WITA"),
    ("Asia/Jayapura", "WIT"),
];

/// A way to write times.
pub struct Style {
    pub display: TimeDisplay,
    /// `None` for UTC and for a zone that this browser does not know.
    parts: Option<Intl::DateTimeFormat>,
}

thread_local! {
    static CURRENT: RefCell<Style> = RefCell::new(Style::new(TimeDisplay::default()));
}

pub fn set(display: &TimeDisplay) {
    CURRENT.with(|c| {
        if c.borrow().display != *display {
            *c.borrow_mut() = Style::new(display.clone());
        }
    });
}

fn with<T>(f: impl FnOnce(&Style) -> T) -> T {
    CURRENT.with(|c| f(&c.borrow()))
}

/// A formatter whose parts are plain numbers. An unknown zone throws, so
/// the constructor is called in a way that catches it.
fn formatter(zone: &str) -> Option<Intl::DateTimeFormat> {
    let options = Object::new();
    for (key, value) in [
        ("timeZone", zone),
        ("hourCycle", "h23"),
        ("year", "numeric"),
        ("month", "numeric"),
        ("day", "numeric"),
        ("hour", "numeric"),
        ("minute", "numeric"),
        ("second", "numeric"),
    ] {
        Reflect::set(&options, &key.into(), &value.into()).ok()?;
    }
    let intl = Reflect::get(&js_sys::global(), &"Intl".into()).ok()?;
    let class: Function = Reflect::get(&intl, &"DateTimeFormat".into())
        .ok()?
        .dyn_into()
        .ok()?;
    let made = Reflect::construct(&class, &Array::of2(&"en-US".into(), &options)).ok()?;
    Some(made.unchecked_into())
}

impl Style {
    pub fn new(display: TimeDisplay) -> Self {
        let parts = (display.timezone != "UTC")
            .then(|| formatter(&display.timezone))
            .flatten();
        Self { display, parts }
    }

    /// Milliseconds that the zone is ahead of UTC at that moment.
    fn ahead(&self, ms: f64) -> f64 {
        let Some(f) = &self.parts else { return 0.0 };
        let mut wall = [0.0; 6];
        for part in f.format_to_parts(&Date::new(&ms.into())) {
            let get = |key: &str| Reflect::get(&part, &key.into()).ok()?.as_string();
            let at = match get("type").as_deref() {
                Some("year") => 0,
                Some("month") => 1,
                Some("day") => 2,
                Some("hour") => 3,
                Some("minute") => 4,
                Some("second") => 5,
                _ => continue,
            };
            wall[at] = get("value").and_then(|v| v.parse().ok()).unwrap_or(0.0);
        }
        let [y, mo, d, h, mi, s] = wall;
        let days = Date::parse(&format!("{y:04.0}-{mo:02.0}-{d:02.0}T00:00:00Z"));
        let secs = h * 3600.0 + mi * 60.0 + s;
        days + secs * 1000.0 - (ms / 1000.0).floor() * 1000.0
    }

    /// `2026-12-28T14:30:05` on the clocks of the zone.
    fn wall(&self, ms: f64) -> String {
        iso(ms + self.ahead(ms))[..19].to_owned()
    }

    /// What follows a time: `WIB`, `UTC` or the name of the zone.
    fn label(&self) -> String {
        let zone = self.display.timezone.as_str();
        match zone {
            _ if self.parts.is_none() => "UTC",
            "Asia/Pontianak" => "WIB",
            "Asia/Ujung_Pandang" => "WITA",
            z => NEAR.iter().find(|n| n.0 == z).map_or(z, |n| n.1),
        }
        .to_owned()
    }

    /// `date` is `2026-12-28`.
    fn date(&self, date: &str) -> String {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let (Some(y), Some(m), Some(d)) = (date.get(..4), date.get(5..7), date.get(8..10)) else {
            return date.to_owned();
        };
        match self.display.date_format.as_str() {
            "dmy" => format!("{d}/{m}/{y}"),
            "text" => {
                let month = m.parse::<usize>().ok().and_then(|m| MONTHS.get(m - 1));
                let month = month.copied().unwrap_or(m);
                format!("{} {month} {y}", d.trim_start_matches('0'))
            }
            _ => date.to_owned(),
        }
    }

    /// `time` is `14:30`.
    fn clock(&self, time: &str) -> String {
        let hour = time.get(..2).and_then(|h| h.parse::<u32>().ok());
        match hour.filter(|_| self.display.hour12) {
            Some(h) => format!(
                "{}{} {}",
                (h + 11) % 12 + 1,
                &time[2..],
                if h < 12 { "AM" } else { "PM" }
            ),
            None => time.to_owned(),
        }
    }

    fn minute(&self, ms: f64) -> String {
        let w = self.wall(ms);
        format!("{} {}", self.date(&w[..10]), self.clock(&w[11..16]))
    }

    /// `2026-12-28 14:30 WIB`.
    pub fn full(&self, ms: f64) -> String {
        format!("{} {}", self.minute(ms), self.label())
    }
}

fn iso(ms: f64) -> String {
    Date::new(&ms.into()).to_iso_string().into()
}

/// A timestamp for tables whose head names the zone: `2026-12-20 17:30`.
pub fn short_time(ts: &str) -> String {
    match epoch_ms(ts) {
        Some(ms) if ts.len() > 10 => with(|s| s.minute(ms)),
        _ => short_date(ts),
    }
}

/// `2026-12-20 17:30 WIB`.
pub fn full_time(ts: &str) -> String {
    format!("{} {}", short_time(ts), zone())
}

/// The day of a timestamp, or a date as it is.
pub fn short_date(ts: &str) -> String {
    with(|s| match epoch_ms(ts) {
        Some(ms) if ts.len() > 10 => s.date(&s.wall(ms)[..10]),
        _ => s.date(ts),
    })
}

/// `17:30`.
pub fn clock(ts: &str) -> String {
    epoch_ms(ts).map_or_else(String::new, |ms| with(|s| s.clock(&s.wall(ms)[11..16])))
}

/// `12-20`, for the axis of a chart.
pub fn month_day(ts: &str) -> String {
    epoch_ms(ts).map_or_else(String::new, |ms| with(|s| s.wall(ms)[5..10].to_owned()))
}

/// Milliseconds since the epoch as an API timestamp.
pub fn timestamp(ms: f64) -> String {
    iso(ms)
}

/// `WIB`, `UTC` or the name of the zone.
pub fn zone() -> String {
    with(Style::label)
}

/// `Time (WIB)`.
pub fn heading(what: &str) -> String {
    format!("{what} ({})", zone())
}

/// The zone for new schedules: `Asia/Jakarta`.
pub fn zone_name() -> String {
    with(|s| s.display.timezone.clone())
}

/// Minutes that the zone is ahead of UTC now.
pub fn offset_minutes() -> i32 {
    (with(|s| s.ahead(now_ms())) / 60_000.0).round() as i32
}

/// `2026-12-28T14:30`, as date fields want it.
pub fn for_field(ms: f64) -> String {
    with(|s| s.wall(ms)[..16].to_owned())
}

/// The other way round, as an API timestamp. Also takes a date alone.
pub fn from_field(local: &str) -> Option<String> {
    let text = match local.len() {
        10 => format!("{local}T00:00:00Z"),
        _ => format!("{local}Z"),
    };
    let wall = epoch_ms(&text)?;
    // The offset may change between the two moments, so look twice.
    let guess = wall - with(|s| s.ahead(wall));
    let at = wall - with(|s| s.ahead(guess));
    // Clocks that go forward skip some times: then the moment after counts.
    let exists = at + with(|s| s.ahead(at)) == wall;
    Some(iso(if exists { at } else { at.max(guess) }))
}

/// The start of the day after `date`.
pub fn day_after(date: &str) -> Option<String> {
    let ms = epoch_ms(&format!("{date}T00:00:00Z"))?;
    from_field(&iso(ms + 86_400_000.0)[..10])
}

/// All zones that this browser knows, UTC first.
pub fn zones() -> Vec<String> {
    let all = || -> Option<Array> {
        let intl = Reflect::get(&js_sys::global(), &"Intl".into()).ok()?;
        let f: Function = Reflect::get(&intl, &"supportedValuesOf".into())
            .ok()?
            .dyn_into()
            .ok()?;
        f.call1(&JsValue::NULL, &"timeZone".into())
            .ok()?
            .dyn_into()
            .ok()
    };
    let mut out = vec!["UTC".to_owned()];
    for z in all().iter().flat_map(Array::iter) {
        out.extend(z.as_string().filter(|z| z != "UTC"));
    }
    out
}
