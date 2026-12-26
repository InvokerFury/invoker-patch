//! When filesystems are expected to be full.
//!
//! The use at the end of each day is taken as a random walk with a steady
//! drift: the mean change per day gives the date, and how much the days
//! differ gives the interval around it. The interval widens with the
//! distance, and one large copy or clean-up widens it a lot, as it should.
//! No date is given unless the growth is larger than what chance explains.

use std::time::Duration;

use invoker_database::repo::forecast::{self as repo, History, NewForecast};
use sqlx::PgPool;
use tokio::sync::watch;

const INTERVAL: Duration = Duration::from_secs(3600);
/// History used. Older growth says little about next week.
pub const HISTORY_DAYS: i32 = 30;
/// Steps from day to day needed: a week has quiet and busy days.
const MIN_STEPS: usize = 7;
/// Nothing is said about filling up later than this.
const HORIZON_DAYS: f64 = 90.0;
const MAX_LATEST_DAYS: f64 = 365.0;
/// 90th percentile of the normal distribution: 80 % lie inside.
const Z: f64 = 1.281_552;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Outlook {
    ShortHistory,
    /// It may fill up, but the days differ too much to give a date.
    Unclear,
    NotSoon,
    /// Nothing is left.
    Full,
    /// Days from now, with an 80 % interval.
    Filling {
        earliest: f64,
        likely: f64,
        latest: Option<f64>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Forecast {
    pub outlook: Outlook,
    pub history_days: f64,
    /// Bytes per day.
    pub growth: Option<f64>,
}

/// The same percentile of Student's t distribution (Cornish-Fisher
/// expansion; within 0.002 from 6 degrees of freedom on).
fn t_quantile(freedom: f64) -> f64 {
    Z + (Z.powi(3) + Z) / (4.0 * freedom)
        + (5.0 * Z.powi(5) + 16.0 * Z.powi(3) + 3.0 * Z) / (96.0 * freedom.powi(2))
}

/// `points`: Unix time and bytes used, ascending. `available`: bytes left now.
pub fn forecast(points: &[(i64, i64)], available: f64) -> Forecast {
    // A step of a few minutes over midnight is not a day.
    let mut kept: Vec<(f64, f64)> = vec![];
    for &(at, used) in points {
        let at = at as f64 / 86_400.0;
        if kept.last().is_none_or(|(last, _)| at - last >= 0.5) {
            kept.push((at, used as f64));
        }
    }
    let steps: Vec<(f64, f64)> = kept
        .windows(2)
        .map(|w| (w[1].0 - w[0].0, w[1].1 - w[0].1))
        .collect();
    let total: f64 = steps.iter().map(|s| s.0).sum();
    // Points are not exactly a day apart.
    if steps.len() < MIN_STEPS || total < MIN_STEPS as f64 - 0.5 {
        return Forecast {
            outlook: if available <= 0.0 {
                Outlook::Full
            } else {
                Outlook::ShortHistory
            },
            history_days: total,
            growth: None,
        };
    }
    let growth = steps.iter().map(|s| s.1).sum::<f64>() / total;
    let freedom = (steps.len() - 1) as f64;
    let variance = steps
        .iter()
        .map(|(t, d)| (d - growth * t).powi(2) / t)
        .sum::<f64>()
        / freedom;
    // After h days the growth is `growth * h`, give or take
    // sqrt(c * (h + h² / total)): the chance of these days, and what is not
    // known about the drift. It reaches `available` at the roots of
    // a h² - b h + available² = 0.
    let c = t_quantile(freedom).powi(2) * variance;
    let a = growth.powi(2) - c / total;
    let b = 2.0 * growth * available + c;
    let root = (b.powi(2) - 4.0 * a * available.powi(2)).max(0.0).sqrt();
    let never = b.powi(2) < 4.0 * a * available.powi(2) || b + root <= 0.0;
    let earliest = if never {
        f64::INFINITY
    } else {
        2.0 * available.powi(2) / (b + root)
    };
    let outlook = if available <= 0.0 {
        Outlook::Full
    } else if growth > 0.0 && a > 0.0 {
        let likely = available / growth;
        // Rounding must not turn the order around.
        let latest = (2.0 * available.powi(2) / (b - root)).max(likely);
        if likely <= HORIZON_DAYS {
            Outlook::Filling {
                earliest: earliest.min(likely),
                likely,
                latest: (latest <= MAX_LATEST_DAYS).then_some(latest),
            }
        } else {
            Outlook::NotSoon
        }
    } else if earliest <= HORIZON_DAYS {
        Outlook::Unclear
    } else {
        Outlook::NotSoon
    };
    Forecast {
        outlook,
        history_days: total,
        growth: Some(growth),
    }
}

fn row(h: &History) -> NewForecast {
    let points: Vec<(i64, i64)> = h.at.iter().copied().zip(h.used.iter().copied()).collect();
    let f = forecast(&points, h.available_bytes as f64);
    let (status, earliest, likely, latest) = match f.outlook {
        Outlook::ShortHistory => ("short_history", None, None, None),
        Outlook::Unclear => ("unclear", None, None, None),
        Outlook::NotSoon => ("not_soon", None, None, None),
        Outlook::Full => ("full", None, None, None),
        Outlook::Filling {
            earliest,
            likely,
            latest,
        } => ("filling", Some(earliest), Some(likely), latest),
    };
    NewForecast {
        agent_id: h.agent_id,
        mount_point: h.mount_point.clone(),
        status,
        used_bytes: h.used_bytes,
        available_bytes: h.available_bytes,
        history_days: f.history_days,
        growth_per_day: f.growth,
        earliest,
        likely,
        latest,
    }
}

/// Note today's use and calculate every forecast. Returns how many.
pub async fn run_once(pool: &PgPool, stale_secs: i64) -> anyhow::Result<usize> {
    repo::record(pool, stale_secs).await?;
    let rows: Vec<NewForecast> = repo::histories(pool, HISTORY_DAYS, stale_secs)
        .await?
        .iter()
        .map(row)
        .collect();
    repo::replace(pool, &rows).await?;
    Ok(rows.len())
}

pub async fn run_loop(pool: PgPool, stale_secs: i64, mut stop: watch::Receiver<bool>) {
    loop {
        match run_once(&pool, stale_secs).await {
            Ok(n) => tracing::debug!(filesystems = n, "filesystem forecast written"),
            Err(e) => {
                metrics::counter!("invoker_forecast_failures_total").increment(1);
                tracing::error!(error = %format!("{e:#}"), "filesystem forecast failed");
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(INTERVAL) => {}
            _ = stop.changed() => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;

    fn days(used: impl IntoIterator<Item = f64>) -> Vec<(i64, i64)> {
        used.into_iter()
            .enumerate()
            .map(|(i, u)| (i as i64 * DAY, (u * 1e9) as i64))
            .collect()
    }

    fn filling(f: Forecast) -> (f64, f64, Option<f64>) {
        match f.outlook {
            Outlook::Filling {
                earliest,
                likely,
                latest,
            } => (earliest, likely, latest),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn steady_growth_gives_the_exact_day() {
        let f = forecast(&days((0..10).map(|d| 10.0 + 2.0 * f64::from(d))), 14e9);
        let (earliest, likely, latest) = filling(f);
        assert!((likely - 7.0).abs() < 1e-6, "{f:?}");
        assert!((earliest - 7.0).abs() < 1e-3 && (latest.expect("latest") - 7.0).abs() < 1e-3);
        assert_eq!(f.growth, Some(2e9));
    }

    #[test]
    fn nothing_left_is_full_now() {
        for used in [vec![], vec![100.0; 12], vec![1.0, 2.0]] {
            assert_eq!(forecast(&days(used), 0.0).outlook, Outlook::Full);
        }
    }

    #[test]
    fn a_week_of_history_is_needed() {
        let line = |n: i32| forecast(&days((0..n).map(f64::from)), 1e9).outlook;
        assert_eq!(line(0), Outlook::ShortHistory);
        assert_eq!(line(7), Outlook::ShortHistory);
        assert!(matches!(line(8), Outlook::Filling { .. }));
        // Many points in little time are no history either.
        let hours: Vec<(i64, i64)> = (0..50).map(|h| (h * 3600, h * 1_000_000)).collect();
        assert_eq!(forecast(&hours, 1e9).outlook, Outlook::ShortHistory);
    }

    #[test]
    fn uneven_days_widen_the_interval_and_chance_gives_no_date() {
        // 1, 3, 1, 3 ... GB a day, 20 GB left.
        let mut used = 0.0;
        let uneven = days((0..15).map(|d| {
            used += if d % 2 == 0 { 1.0 } else { 3.0 };
            used
        }));
        let (earliest, likely, latest) = filling(forecast(&uneven, 20e9));
        assert!((9.0..11.0).contains(&likely));
        assert!(earliest < likely - 1.0 && latest.expect("latest") > likely + 1.0);

        // Backups that come and go: large steps, no direction.
        let saw = days((0..15).map(|d| 50.0 + 10.0 * f64::from(d % 3)));
        assert_eq!(forecast(&saw, 15e9).outlook, Outlook::Unclear);
        // One large copy in a quiet month is no trend.
        let copy = days((0..30).map(|d| if d < 20 { 10.0 } else { 60.0 }));
        assert_eq!(forecast(&copy, 40e9).outlook, Outlook::Unclear);
    }

    #[test]
    fn no_alarm_without_growth() {
        for used in [
            vec![10.0; 12],
            (0..12).map(|d| 50.0 - f64::from(d)).collect(),
        ] {
            assert_eq!(forecast(&days(used), 5e9).outlook, Outlook::NotSoon);
        }
        // Growing, but there is room for years.
        let slow = days((0..12).map(|d| 10.0 + f64::from(d) * 0.1));
        assert_eq!(forecast(&slow, 500e9).outlook, Outlook::NotSoon);
    }

    #[test]
    fn missing_days_do_not_change_the_rate() {
        let all = days((0..20).map(|d| f64::from(d) * 2.0));
        let gaps: Vec<(i64, i64)> = all
            .iter()
            .copied()
            .filter(|(at, _)| !(5..11).contains(&(at / DAY)))
            .collect();
        assert_eq!(forecast(&gaps, 20e9).growth, Some(2e9));
    }

    #[test]
    fn the_quantile_matches_the_table() {
        for (freedom, t) in [(6.0, 1.440), (10.0, 1.372), (29.0, 1.311)] {
            assert!((t_quantile(freedom) - t).abs() < 0.002, "{freedom}");
        }
    }

    /// Simulated filesystems whose real growth is known: about four in five
    /// must be inside the interval at the day that was called likely.
    #[test]
    fn the_interval_holds_as_often_as_it_says() {
        let mut state = 7u64;
        let mut uniform = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            (state >> 11) as f64 / (1u64 << 53) as f64
        };
        // Sum of twelve: close to a normal distribution.
        let mut step = || 2.0 + (0..12).map(|_| uniform()).sum::<f64>() - 6.0;
        let (mut inside, mut n) = (0, 0);
        for _ in 0..2000 {
            let mut used = 0.0;
            let points = days((0..15).map(|_| {
                used += step();
                used
            }));
            let (earliest, _, latest) = match forecast(&points, 20e9).outlook {
                Outlook::Filling {
                    earliest,
                    likely,
                    latest,
                } => (earliest, likely, latest.unwrap_or(f64::INFINITY)),
                _ => continue,
            };
            // Full when the use first stays above the limit at a day's end.
            let (mut more, mut day) = (0.0, 0.0);
            while more < 20.0 {
                more += step();
                day += 1.0;
            }
            n += 1;
            inside += i32::from((earliest..=latest + 1.0).contains(&day));
        }
        let share = f64::from(inside) / f64::from(n);
        assert!(n > 1900 && (0.75..0.92).contains(&share), "{share} of {n}");
    }
}
