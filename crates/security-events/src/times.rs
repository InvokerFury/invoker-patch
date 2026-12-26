//! Times as products write them.

use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

/// RFC 3339, the same with an offset like `+0700` or none, or seconds,
/// milliseconds, microseconds or nanoseconds since 1970. `local` counts where
/// the text has no offset.
pub fn parse(s: &str, local: UtcOffset) -> Option<OffsetDateTime> {
    let s = s.trim();
    if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
        return checked(PrimitiveDateTime::new(t.date(), t.time()), t.offset());
    }
    if s.len() >= 9 && s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return epoch(s);
    }
    let b = s.as_bytes();
    if !s.is_ascii() || b.len() < 19 {
        return None;
    }
    let day = Date::parse(&s[..10], format_description!("[year]-[month]-[day]")).ok()?;
    if !matches!(b[10], b'T' | b' ' | b't') {
        return None;
    }
    let time = Time::parse(&s[11..19], format_description!("[hour]:[minute]:[second]")).ok()?;
    let mut rest = &s[19..];
    let mut nanos = 0;
    if let Some(r) = rest.strip_prefix(['.', ',']) {
        let digits = r.bytes().take_while(u8::is_ascii_digit).count();
        nanos = fraction(&r[..digits])?;
        rest = &r[digits..];
    }
    let offset = match rest.trim() {
        "" => local,
        "Z" | "z" => UtcOffset::UTC,
        o => parse_offset(o)?,
    };
    let time = time.replace_nanosecond(nanos).ok()?;
    checked(PrimitiveDateTime::new(day, time), offset)
}

/// Without a panic near the ends of what a date can be.
fn checked(t: PrimitiveDateTime, offset: UtcOffset) -> Option<OffsetDateTime> {
    (1971..=9000)
        .contains(&t.year())
        .then(|| t.assume_offset(offset).to_offset(UtcOffset::UTC))
}

fn fraction(digits: &str) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    let nine: String = digits
        .chars()
        .chain(std::iter::repeat('0'))
        .take(9)
        .collect();
    nine.parse().ok()
}

/// `+0700` or `+07:00`.
pub fn parse_offset(s: &str) -> Option<UtcOffset> {
    let sign = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: String = s[1..].chars().filter(|c| *c != ':').collect();
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (h, m): (i8, i8) = (digits[..2].parse().ok()?, digits[2..].parse().ok()?);
    UtcOffset::from_hms(sign * h, sign * m, 0).ok()
}

fn epoch(s: &str) -> Option<OffsetDateTime> {
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    let n: i128 = whole.parse().ok()?;
    let nanos = match whole.len() {
        9..=10 => n * 1_000_000_000 + i128::from(fraction(frac).unwrap_or(0)),
        12..=13 => n * 1_000_000,
        15..=16 => n * 1000,
        18..=19 => n,
        _ => return None,
    };
    OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
}

/// `Oct 11 22:14:15` or `Oct  1 22:14:15`: no year, so the one that is
/// nearest to now. Some senders add a fraction of the second. Returns what
/// follows, too.
pub fn bsd(s: &str, local: UtcOffset, now: OffsetDateTime) -> Option<(OffsetDateTime, &str)> {
    let b = s.as_bytes();
    if b.len() < 15 || !b[..15].is_ascii() || b[3] != b' ' || b[6] != b' ' {
        return None;
    }
    let month = match &s[..3] {
        "Jan" => Month::January,
        "Feb" => Month::February,
        "Mar" => Month::March,
        "Apr" => Month::April,
        "May" => Month::May,
        "Jun" => Month::June,
        "Jul" => Month::July,
        "Aug" => Month::August,
        "Sep" => Month::September,
        "Oct" => Month::October,
        "Nov" => Month::November,
        "Dec" => Month::December,
        _ => return None,
    };
    let day: u8 = s[4..6].trim().parse().ok()?;
    let time = Time::parse(&s[7..15], format_description!("[hour]:[minute]:[second]")).ok()?;
    let mut rest = &s[15..];
    let mut nanos = 0;
    if let Some(r) = rest.strip_prefix('.') {
        let digits = r.bytes().take_while(u8::is_ascii_digit).count();
        if let Some(n) = fraction(&r[..digits]) {
            nanos = n;
            rest = &r[digits..];
        }
    }
    let time = time.replace_nanosecond(nanos).ok()?;
    let at = (now.year() - 1..=now.year() + 1)
        .filter_map(|y| Date::from_calendar_date(y, month, day).ok())
        .filter_map(|d| checked(PrimitiveDateTime::new(d, time), local))
        .min_by_key(|t| (*t - now).abs())?;
    Some((at, rest))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn formats() {
        let at = datetime!(2026-12-26 03:04:05 UTC);
        let jakarta = UtcOffset::from_hms(7, 0, 0).expect("offset");
        for s in [
            "2026-12-26T03:04:05Z",
            "2026-12-26T10:04:05+07:00",
            "2026-12-26T10:04:05.000+0700",
            "2026-12-26 10:04:05",
            "1798254245",
            "1798254245000",
            "1798254245000000",
            "1798254245000000000",
        ] {
            assert_eq!(parse(s, jakarta), Some(at), "{s}");
        }
        assert_eq!(
            parse("2026-12-26T03:04:05.5+0000", jakarta),
            Some(datetime!(2026-12-26 03:04:05.5 UTC))
        );
        for s in [
            "",
            "yesterday",
            "2026-13-01T00:00:00Z",
            "2026-12-26T03:04:05+99",
            "12345",
            "٢026-12-26T03:04:05",
            "0000-01-01 00:00:00",
            "9999-12-31 23:59:59 -2359",
            "9999-12-31T23:59:59-01:00",
            "0000-01-01T00:00:00+01:00",
        ] {
            assert_eq!(parse(s, jakarta), None, "{s}");
        }
    }

    #[test]
    fn a_year_is_found() {
        let utc = UtcOffset::UTC;
        let now = datetime!(2027-01-01 00:00:10 UTC);
        let (t, rest) = bsd("Dec 31 23:59:59 web-1 x", utc, now).expect("time");
        assert_eq!((t, rest), (datetime!(2026-12-31 23:59:59 UTC), " web-1 x"));
        let (t, _) = bsd("Jan  1 00:00:12 web-1 x", utc, now).expect("time");
        assert_eq!(t, datetime!(2027-01-01 00:00:12 UTC));
        let (t, rest) = bsd("Dec 31 23:59:59.25 web-1 x", utc, now).expect("time");
        assert_eq!(
            (t, rest),
            (datetime!(2026-12-31 23:59:59.25 UTC), " web-1 x")
        );
        assert!(bsd("Feb 30 00:00:12 x", utc, now).is_none());
        assert!(bsd("Oct 11 2é:14:15", utc, now).is_none());
    }
}
