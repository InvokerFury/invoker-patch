//! Looks for a newer release of this platform, so that the dashboard can say
//! so. It only reads a version number: nothing is downloaded or installed.

use std::time::Duration;

use anyhow::Context;
use invoker_agent_protocol::release::parse_version;
use invoker_config::UpdatesConfig;
use invoker_cve_intelligence::fetch::{Fetched, Fetcher, Validators};
use invoker_database::repo::server_release;
use sqlx::PgPool;
use time::OffsetDateTime;
use tokio::sync::watch;

/// After a failure, and to notice that the last answer is old.
const TICK: Duration = Duration::from_secs(3600);
const EVERY: time::Duration = time::Duration::hours(12);
/// The answer describes one release and its files.
const MAX_BYTES: u64 = 1024 * 1024;

/// The version of a finished release, without the `v` of its tag.
fn version(body: &[u8]) -> anyhow::Result<String> {
    let r: serde_json::Value =
        serde_json::from_slice(body).context("not the description of a release")?;
    let set = |k: &str| r[k].as_bool() == Some(true);
    anyhow::ensure!(
        !set("draft") && !set("prerelease"),
        "the release is not finished"
    );
    let tag = r["tag_name"].as_str().context("the release has no tag")?;
    let v = tag.strip_prefix('v').unwrap_or(tag);
    parse_version(v).context("the tag is not a version")?;
    Ok(v.to_owned())
}

/// Ask once and store the answer.
pub async fn check(pool: &PgPool, fetcher: &Fetcher, url: &str) -> anyhow::Result<String> {
    let Fetched::Body { bytes, .. } = fetcher.get(url, &Validators::default()).await? else {
        anyhow::bail!("no answer with a release");
    };
    let v = version(&bytes)?;
    server_release::set(pool, &v).await?;
    Ok(v)
}

async fn tick(pool: &PgPool, fetcher: &Fetcher, url: &str) -> anyhow::Result<()> {
    let last = server_release::get(pool).await?;
    if last.is_some_and(|l| OffsetDateTime::now_utc() - l.checked_at < EVERY) {
        return Ok(());
    }
    let version = check(pool, fetcher, url).await?;
    tracing::debug!(version, "looked for a newer release");
    Ok(())
}

pub async fn run_loop(pool: PgPool, cfg: UpdatesConfig, mut stop: watch::Receiver<bool>) {
    if !cfg.enabled {
        if let Err(e) = server_release::clear(&pool).await {
            tracing::warn!(error = %e, "could not forget the newest release");
        }
        return;
    }
    let fetcher = match Fetcher::new(Duration::from_secs(30), MAX_BYTES, 2) {
        Ok(f) => f,
        Err(e) => return tracing::error!(error = %e, "cannot look for releases"),
    };
    loop {
        tokio::select! {
            r = tick(&pool, &fetcher, &cfg.url) => if let Err(e) = r {
                tracing::warn!(error = %format!("{e:#}"), "could not look for a newer release");
            },
            _ = stop.changed() => break,
        }
        tokio::select! {
            _ = tokio::time::sleep(TICK) => {}
            _ = stop.changed() => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::version;

    #[test]
    fn only_a_finished_release_with_a_version_counts() {
        assert_eq!(version(br#"{"tag_name":"v1.2.3"}"#).expect("ok"), "1.2.3");
        for bad in [
            r#"{"tag_name":"v1.2.3","draft":true}"#,
            r#"{"tag_name":"v1.2.3","prerelease":true}"#,
            r#"{"tag_name":"v1.2.3-rc1"}"#,
            r#"{"tag_name":"<b>1.2.3</b>"}"#,
            r#"{"message":"Not Found"}"#,
            "<html>",
        ] {
            assert!(version(bad.as_bytes()).is_err(), "{bad}");
        }
    }
}
