//! Times in texts for people: alerts, emails and PDF reports.
//!
//! The setting belongs to the whole process, like the outbound proxy, and
//! is read from the database again and again. Before that, times are in UTC.
//! What programs read (the API, CSV files, the audit feed) stays in UTC.

use std::sync::{Arc, PoisonError, RwLock};

use jiff::Timestamp;
use jiff::tz::{Offset, TimeZone};
use time::{Date, OffsetDateTime, UtcOffset};

/// `2026-12-28`, `28/12/2026` and `28 Dec 2026`.
pub const DATE_FORMATS: &[&str] = &["iso", "dmy", "text"];

#[derive(Clone, Debug, PartialEq)]
pub struct Format {
    zone: TimeZone,
    label: String,
    date: String,
    twelve_hours: bool,
}

/// Whether times can be written in this zone.
pub fn knows(zone: &str) -> bool {
    TimeZone::get(zone).is_ok()
}

/// What follows a time. Short names are not unique in the world, so only
/// those of Indonesia are used, and otherwise the name of the zone.
fn label(zone: &str) -> &str {
    match zone {
        "Asia/Jakarta" | "Asia/Pontianak" => "WIB",
        "Asia/Makassar" | "Asia/Ujung_Pandang" => "WITA",
        "Asia/Jayapura" => "WIT",
        "Etc/UTC" => "UTC",
        other => other,
    }
}

impl Format {
    /// `None` for a zone that is not known.
    pub fn new(zone: &str, date: &str, twelve_hours: bool) -> Option<Self> {
        Some(Self {
            zone: TimeZone::get(zone).ok()?,
            label: label(zone).to_owned(),
            date: date.to_owned(),
            twelve_hours,
        })
    }

    fn utc() -> Self {
        Self {
            zone: TimeZone::UTC,
            label: "UTC".into(),
            date: "iso".into(),
            twelve_hours: false,
        }
    }

    fn local(&self, t: OffsetDateTime) -> OffsetDateTime {
        let secs = Timestamp::from_second(t.unix_timestamp())
            .map_or(0, |at| self.zone.to_offset(at).seconds());
        t.to_offset(UtcOffset::from_whole_seconds(secs).unwrap_or(UtcOffset::UTC))
    }

    fn day(&self, d: Date) -> String {
        let (y, m, day) = (d.year(), u8::from(d.month()), d.day());
        match self.date.as_str() {
            "dmy" => format!("{day:02}/{m:02}/{y}"),
            "text" => format!("{day} {} {y}", &d.month().to_string()[..3]),
            _ => format!("{y:04}-{m:02}-{day:02}"),
        }
    }

    /// Date and time without the zone, for tables whose head names it.
    pub fn minute(&self, t: OffsetDateTime) -> String {
        let t = self.local(t);
        let (h, m) = (t.hour(), t.minute());
        let day = self.day(t.date());
        if self.twelve_hours {
            let half = if h < 12 { "AM" } else { "PM" };
            format!("{day} {}:{m:02} {half}", (h + 11) % 12 + 1)
        } else {
            format!("{day} {h:02}:{m:02}")
        }
    }

    /// `2026-12-28 14:30 WIB`.
    pub fn full(&self, t: OffsetDateTime) -> String {
        format!("{} {}", self.minute(t), self.label)
    }

    /// The first moment of a day. A day that the zone skips begins with the next.
    fn start(&self, d: Date) -> Option<OffsetDateTime> {
        let day = jiff::civil::date(
            i16::try_from(d.year()).ok()?,
            i8::try_from(u8::from(d.month())).ok()?,
            i8::try_from(d.day()).ok()?,
        );
        let at = day.to_zoned(self.zone.clone()).ok()?.timestamp();
        OffsetDateTime::from_unix_timestamp(at.as_second()).ok()
    }
}

static CURRENT: RwLock<Option<Arc<Format>>> = RwLock::new(None);

/// Use `format` in this process.
pub fn set(format: Format) {
    *CURRENT.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(format));
}

pub fn current() -> Arc<Format> {
    CURRENT
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or_else(|| Arc::new(Format::utc()))
}

/// `2026-12-28 14:30 WIB`.
pub fn full(t: OffsetDateTime) -> String {
    current().full(t)
}

/// `2026-12-28 14:30`.
pub fn minute(t: OffsetDateTime) -> String {
    current().minute(t)
}

/// The day of a moment.
pub fn day(t: OffsetDateTime) -> String {
    let f = current();
    f.day(f.local(t).date())
}

/// `WIB`, `UTC` or the name of the zone.
pub fn zone() -> String {
    current().label.clone()
}

/// First and last moment of a day.
pub fn day_bounds(d: Date) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let f = current();
    let end = f.start(d.next_day()?)? - time::Duration::NANOSECOND;
    Some((f.start(d)?, end))
}

/// For instructions to a program: `Asia/Jakarta (UTC+07:00 now)`.
pub fn describe(now: OffsetDateTime) -> String {
    let f = current();
    let secs = Timestamp::from_second(now.unix_timestamp())
        .map_or(Offset::UTC, |t| f.zone.to_offset(t))
        .seconds();
    let sign = if secs < 0 { '-' } else { '+' };
    let (h, m) = (secs.abs() / 3600, secs.abs() % 3600 / 60);
    let name = f.zone.iana_name().unwrap_or("UTC");
    format!("{name} (UTC{sign}{h:02}:{m:02} now)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::{date, datetime};

    const T: OffsetDateTime = datetime!(2026-12-28 17:05:59 UTC);

    #[test]
    fn times_are_written_in_the_zone() {
        let f = |z, d, h| Format::new(z, d, h).expect("zone").full(T);
        assert_eq!(f("Asia/Jakarta", "iso", false), "2026-12-29 00:05 WIB");
        assert_eq!(f("Asia/Jakarta", "dmy", true), "29/12/2026 12:05 AM WIB");
        assert_eq!(f("Asia/Makassar", "text", false), "29 Dec 2026 01:05 WITA");
        assert_eq!(f("UTC", "text", true), "28 Dec 2026 5:05 PM UTC");
        assert!(Format::new("Asia/Atlantis", "iso", false).is_none());
        assert!(!knows("../etc/passwd") && !knows(""));
    }

    #[test]
    fn summer_time_counts() {
        let f = Format::new("Europe/Berlin", "iso", false).expect("zone");
        assert_eq!(
            f.minute(datetime!(2026-07-01 12:00 UTC)),
            "2026-07-01 14:00"
        );
        assert_eq!(
            f.minute(datetime!(2026-01-01 12:00 UTC)),
            "2026-01-01 13:00"
        );
        // The day on which the clocks go forward has 23 hours.
        let (a, b) = (
            f.start(date!(2026 - 03 - 29)),
            f.start(date!(2026 - 03 - 30)),
        );
        assert_eq!(b.zip(a).map(|(b, a)| (b - a).whole_hours()), Some(23));
    }

    #[test]
    fn a_day_begins_at_local_midnight() {
        let f = Format::new("Asia/Jakarta", "iso", false).expect("zone");
        assert_eq!(
            f.start(date!(2026 - 12 - 28)),
            Some(datetime!(2026-12-27 17:00 UTC))
        );
    }
}
