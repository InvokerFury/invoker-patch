//! Provider runs and the scheduling loop.

use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use invoker_config::IntelConfig;
use invoker_cve_intelligence::fetch::{
    Downloaded, Fetched, Fetcher, Validators, decompress_limited,
};
use invoker_cve_intelligence::osv::{self, Ecosystem, OsvAdvisory};
use invoker_cve_intelligence::{Provider, epss, kev, nvd, oracle};
use invoker_database::repo::{cves, vulns};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::watch;

/// A provider and the URL it is fetched from.
#[derive(Clone, Debug)]
pub struct Feed {
    pub provider: Provider,
    pub url: String,
    /// Tried when `url` fails (KEV and EPSS).
    pub fallback_url: Option<String>,
    pub enabled: bool,
    pub interval_secs: u32,
}

/// NVD paging and rate-limit settings.
#[derive(Clone)]
pub struct NvdOptions {
    /// Sent as the `apiKey` header; never logged.
    pub api_key: Option<String>,
    pub page_size: u32,
    pub request_interval: Duration,
    pub max_pages_per_run: u32,
}

impl Default for NvdOptions {
    fn default() -> Self {
        Self {
            api_key: None,
            page_size: 2000,
            request_interval: Duration::from_secs(6),
            max_pages_per_run: 100,
        }
    }
}

impl Feed {
    pub fn from_config(cfg: &IntelConfig) -> Vec<Feed> {
        let osv_feeds = Ecosystem::ALL.iter().map(|e| Feed {
            provider: Provider::Osv(*e),
            url: cfg.osv.url.clone(),
            fallback_url: None,
            enabled: cfg.enabled
                && cfg.osv.enabled
                && cfg.osv.ecosystems.iter().any(|n| n == e.config_name()),
            interval_secs: cfg.osv.interval_secs,
        });
        let mut feeds = vec![
            Feed {
                provider: Provider::Kev,
                url: cfg.kev.url.clone(),
                fallback_url: cfg.kev.fallback().map(str::to_owned),
                enabled: cfg.enabled && cfg.kev.enabled,
                interval_secs: cfg.kev.interval_secs,
            },
            Feed {
                provider: Provider::Epss,
                url: cfg.epss.url.clone(),
                fallback_url: cfg.epss.fallback().map(str::to_owned),
                enabled: cfg.enabled && cfg.epss.enabled,
                interval_secs: cfg.epss.interval_secs,
            },
            Feed {
                provider: Provider::Nvd,
                url: cfg.nvd.url.clone(),
                fallback_url: None,
                enabled: cfg.enabled && cfg.nvd.enabled,
                interval_secs: cfg.nvd.interval_secs,
            },
        ];
        feeds.extend(osv_feeds);
        feeds.push(Feed {
            provider: Provider::OracleElsa,
            url: cfg.oracle.url.clone(),
            fallback_url: None,
            enabled: cfg.enabled && cfg.oracle.enabled,
            interval_secs: cfg.oracle.interval_secs,
        });
        feeds
    }
}

/// OSV archive and incremental settings.
#[derive(Clone)]
pub struct OsvOptions {
    pub max_archive_bytes: u64,
    pub max_incremental_records: u32,
    /// Pause between single-record downloads in incremental runs.
    pub request_interval: Duration,
}

impl Default for OsvOptions {
    fn default() -> Self {
        Self {
            max_archive_bytes: 4 * 1024 * 1024 * 1024,
            max_incremental_records: 3000,
            request_interval: Duration::from_millis(20),
        }
    }
}

/// Advisories applied per transaction.
const OSV_BATCH: usize = 1000;

/// Result of one successful run.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    /// Records in the feed. `None` when the server reported it unchanged.
    pub records: Option<i64>,
    pub data_version: Option<String>,
    pub cursor: Value,
    /// Provider-specific change counts, logged and returned to callers.
    pub detail: Value,
    /// Run again after this many seconds instead of the interval.
    pub next_run_in_secs: Option<i64>,
}

/// Minimum relative size of a new full catalog compared to the stored one.
/// A sudden drop below this is treated as a broken or truncated feed.
const SHRINK_GUARD: f64 = 0.9;
/// EPSS moves at least this large are recorded in CVE history.
pub const EPSS_MATERIAL_DELTA: f32 = 0.1;

#[derive(Clone)]
pub struct Syncer {
    pub pool: PgPool,
    pub fetcher: Fetcher,
    pub max_bytes: u64,
    /// Seconds after which a `running` claim is considered abandoned.
    pub lease_secs: i64,
    pub nvd: NvdOptions,
    pub osv: OsvOptions,
}

impl Syncer {
    /// Register (or refresh) every configured provider.
    pub async fn register(&self, feeds: &[Feed]) -> anyhow::Result<()> {
        for f in feeds {
            cves::ensure_source(
                &self.pool,
                f.provider.code(),
                f.provider.display_name(),
                f.enabled,
                f.interval_secs,
            )
            .await?;
        }
        Ok(())
    }

    /// Run `feed` if it is due and not claimed elsewhere. Returns `None`
    /// when there was nothing to do.
    pub async fn run_if_due(&self, feed: &Feed) -> anyhow::Result<Option<RunOutcome>> {
        match self.claim(feed).await? {
            Some(cursor) => self.execute(feed, cursor).await.map(Some),
            None => Ok(None),
        }
    }

    /// Claim a due run; `Some(cursor)` means this caller owns it.
    pub async fn claim(&self, feed: &Feed) -> anyhow::Result<Option<Value>> {
        Ok(cves::claim_due(&self.pool, feed.provider.code(), self.lease_secs).await?)
    }

    /// Execute a claimed run and record its outcome on the source.
    pub async fn execute(&self, feed: &Feed, cursor: Value) -> anyhow::Result<RunOutcome> {
        let code = feed.provider.code();
        let started = Instant::now();
        tracing::info!(provider = code, "synchronisation started");
        let result = self.run(feed, cursor).await;
        let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
        let labels = [("provider", code)];
        metrics::histogram!("invoker_intel_sync_duration_seconds", &labels)
            .record(started.elapsed().as_secs_f64());
        match result {
            Ok(outcome) => {
                cves::finish_success(
                    &self.pool,
                    code,
                    &cves::SyncSuccess {
                        duration_ms,
                        records: outcome.records,
                        data_version: outcome.data_version.as_deref(),
                        cursor: &outcome.cursor,
                        next_run_in_secs: outcome.next_run_in_secs,
                    },
                )
                .await?;
                metrics::counter!("invoker_intel_sync_total", "provider" => code, "result" => "ok")
                    .increment(1);
                if let Some(n) = outcome.records {
                    metrics::gauge!("invoker_intel_records", &labels).set(n as f64);
                }
                metrics::gauge!("invoker_intel_last_success_timestamp_seconds", &labels)
                    .set(time::OffsetDateTime::now_utc().unix_timestamp() as f64);
                tracing::info!(provider = code, duration_ms, records = ?outcome.records,
                    version = outcome.data_version.as_deref().unwrap_or("unchanged"),
                    detail = %outcome.detail, "synchronisation succeeded");
                if affects_assessments(feed.provider, &outcome.detail) {
                    let hosts = vulns::request_all(&self.pool).await?;
                    tracing::info!(
                        provider = code,
                        hosts,
                        "advisory data changed; hosts queued for reassessment"
                    );
                }
                Ok(outcome)
            }
            Err(e) => {
                let msg = format!("{e:#}");
                cves::finish_failure(&self.pool, code, duration_ms, &msg).await?;
                metrics::counter!("invoker_intel_sync_total", "provider" => code, "result" => "failed")
                    .increment(1);
                tracing::error!(provider = code, duration_ms, error = %msg,
                    "synchronisation failed; previous data kept");
                Err(e)
            }
        }
    }

    async fn run(&self, feed: &Feed, cursor: Value) -> anyhow::Result<RunOutcome> {
        if feed.provider == Provider::Nvd {
            return self.run_nvd(feed, cursor).await;
        }
        if let Provider::Osv(eco) = feed.provider {
            return self.run_osv(feed, eco, cursor).await;
        }
        if feed.provider == Provider::OracleElsa {
            return self.run_oracle(feed, cursor).await;
        }
        let validators: Validators =
            serde_json::from_value(cursor.get("http").cloned().unwrap_or(Value::Null))
                .unwrap_or_default();
        let mut from_fallback = false;
        let fetched = match (
            self.fetcher.get(&feed.url, &validators).await,
            &feed.fallback_url,
        ) {
            (Err(e), Some(fallback)) => {
                tracing::warn!(provider = feed.provider.code(), error = %e, fallback,
                    "feed download failed, using the fallback address");
                from_fallback = true;
                // Validators belong to the main address.
                self.fetcher
                    .get(fallback, &Validators::default())
                    .await
                    .with_context(|| format!("downloading feed ({e}), then its fallback"))?
            }
            (result, _) => result.context("downloading feed")?,
        };
        let (bytes, validators) = match fetched {
            Fetched::NotModified => {
                return Ok(RunOutcome {
                    records: None,
                    data_version: None,
                    cursor,
                    detail: json!({ "not_modified": true }),
                    next_run_in_secs: None,
                });
            }
            Fetched::Body { bytes, .. } if from_fallback => (bytes, Validators::default()),
            Fetched::Body { bytes, validators } => (bytes, validators),
        };
        let bytes = decompress_limited(&bytes, self.max_bytes).context("decompressing feed")?;
        let prev_version = cursor
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_owned);
        match feed.provider {
            Provider::Kev => self.apply_kev(&bytes, prev_version, validators).await,
            Provider::Epss => self.apply_epss(&bytes, prev_version, validators).await,
            Provider::Nvd | Provider::Osv(_) | Provider::OracleElsa => {
                unreachable!("handled above")
            }
        }
    }

    async fn apply_kev(
        &self,
        bytes: &[u8],
        prev_version: Option<String>,
        validators: Validators,
    ) -> anyhow::Result<RunOutcome> {
        let catalog = kev::parse(bytes).context("parsing KEV catalog")?;
        let records = catalog.entries.len() as i64;
        let cursor = json!({ "http": validators, "version": catalog.version });
        if prev_version.as_deref() == Some(catalog.version.as_str()) {
            return Ok(RunOutcome {
                records: Some(records),
                data_version: Some(catalog.version),
                cursor,
                detail: json!({ "unchanged_version": true }),
                next_run_in_secs: None,
            });
        }
        // Versions are dates (2026.12.22). The copy on GitHub can lag behind.
        if let Some(prev) = prev_version.filter(|p| *p > catalog.version) {
            return Ok(RunOutcome {
                records: None,
                cursor: json!({ "http": {}, "version": prev }),
                data_version: Some(prev),
                detail: json!({ "older_version": catalog.version }),
                next_run_in_secs: None,
            });
        }
        let prev = cves::kev_count(&self.pool).await?;
        if prev >= 100 && (records as f64) < prev as f64 * SHRINK_GUARD {
            bail!(
                "refusing KEV catalog {} with {records} entries: {prev} are stored (possible truncated feed)",
                catalog.version
            );
        }
        let rows: Vec<cves::KevRecord<'_>> = catalog
            .entries
            .iter()
            .map(|e| cves::KevRecord {
                cve_id: &e.cve_id,
                vendor: e.vendor.as_deref(),
                product: e.product.as_deref(),
                name: e.name.as_deref(),
                date_added: e.date_added,
                description: e.description.as_deref(),
                required_action: e.required_action.as_deref(),
                due_date: e.due_date,
                ransomware: e.ransomware,
            })
            .collect();
        let mut tx = self.pool.begin().await?;
        let outcome = cves::apply_kev(&mut tx, &rows).await?;
        tx.commit().await?;
        Ok(RunOutcome {
            records: Some(records),
            data_version: Some(catalog.version.clone()),
            cursor,
            detail: json!({ "added": outcome.added, "removed": outcome.removed,
                "updated": outcome.updated, "rejected": catalog.rejected }),
            next_run_in_secs: None,
        })
    }

    async fn apply_epss(
        &self,
        bytes: &[u8],
        prev_version: Option<String>,
        validators: Validators,
    ) -> anyhow::Result<RunOutcome> {
        let snap = epss::parse(bytes).context("parsing EPSS feed")?;
        let records = snap.scores.len() as i64;
        let version = snap.score_date.to_string();
        let cursor = json!({ "http": validators, "version": version });
        if let Some(prev) = prev_version.as_deref() {
            // ISO dates compare correctly as strings.
            if prev == version {
                return Ok(RunOutcome {
                    records: Some(records),
                    data_version: Some(version),
                    cursor,
                    detail: json!({ "unchanged_version": true }),
                    next_run_in_secs: None,
                });
            }
            if version.as_str() < prev {
                bail!(
                    "refusing EPSS scores dated {version}: scores dated {prev} are already stored"
                );
            }
        }
        let prev = cves::epss_count(&self.pool).await?;
        if prev >= 1000 && (records as f64) < prev as f64 * SHRINK_GUARD {
            bail!(
                "refusing EPSS feed with {records} scores: {prev} are stored (possible truncated feed)"
            );
        }
        let rows: Vec<cves::EpssRecord<'_>> = snap
            .scores
            .iter()
            .map(|s| cves::EpssRecord {
                cve_id: &s.cve_id,
                epss: s.epss,
                percentile: s.percentile,
            })
            .collect();
        let mut tx = self.pool.begin().await?;
        let outcome =
            cves::apply_epss(&mut tx, snap.score_date, &rows, EPSS_MATERIAL_DELTA).await?;
        tx.commit().await?;
        Ok(RunOutcome {
            records: Some(records),
            data_version: Some(version),
            cursor,
            detail: json!({ "new_cves": outcome.new_cves, "updated": outcome.updated,
                "material_changes": outcome.material_changes, "rejected": snap.rejected,
                "model_version": snap.model_version }),
            next_run_in_secs: None,
        })
    }

    /// NVD: resumable paging. The cursor is either
    /// `{"mode":"full","start_index":N,"started_at":T}` (initial load of the
    /// whole catalogue) or `{"mode":"incremental","last_modified":T}`
    /// (windows of at most 120 days up to now). Progress is saved after every
    /// page, and each page is applied in its own transaction.
    async fn run_nvd(&self, feed: &Feed, cursor: Value) -> anyhow::Result<RunOutcome> {
        let code = feed.provider.code();
        let opts = &self.nvd;
        let now = time::OffsetDateTime::now_utc();
        let ts = |v: &Value, k: &str| {
            v.get(k)
                .and_then(Value::as_i64)
                .and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
        };
        let mut state = cursor.clone();
        if state.get("mode").and_then(Value::as_str).is_none() {
            state = json!({ "mode": "full", "start_index": 0, "started_at": now.unix_timestamp() });
        }
        let headers: Vec<(&'static str, &str)> = opts
            .api_key
            .as_deref()
            .map(|k| ("apiKey", k))
            .into_iter()
            .collect();
        let mut totals = cves::NvdOutcome::default();
        let mut records = 0i64;
        let mut pages = 0u32;
        let mut latest: Option<time::OffsetDateTime> = None;
        let mut more = false;

        loop {
            if pages == opts.max_pages_per_run {
                more = true;
                break;
            }
            let incremental = state["mode"] == "incremental";
            let start_index = state
                .get("start_index")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let window = if incremental {
                let from = ts(&state, "last_modified").context("cursor lacks last_modified")?;
                if from >= now - time::Duration::minutes(1) {
                    break; // already up to date
                }
                let to = (from + time::Duration::days(nvd::MAX_WINDOW_DAYS)).min(now);
                Some((from, to))
            } else {
                None
            };
            if pages > 0 {
                tokio::time::sleep(opts.request_interval).await;
            }
            let url = nvd::page_url(&feed.url, start_index, opts.page_size, window);
            let bytes = match self
                .fetcher
                .get_with_headers(&url, &Validators::default(), &headers)
                .await
                .with_context(|| format!("downloading NVD page at index {start_index}"))?
            {
                Fetched::Body { bytes, .. } => bytes,
                Fetched::NotModified => bail!("unexpected 304 from NVD"),
            };
            let page = nvd::parse_page(&bytes)
                .with_context(|| format!("parsing NVD page at index {start_index}"))?;
            pages += 1;
            let rows: Vec<cves::NvdRecord<'_>> = page.items.iter().map(nvd_record).collect();
            let mut tx = self.pool.begin().await?;
            let o = cves::apply_nvd(&mut tx, &rows, incremental).await?;
            tx.commit().await?;
            records += page.items.len() as i64;
            totals.new_cves += o.new_cves;
            totals.updated += o.updated;
            totals.newly_published += o.newly_published;
            totals.severity_changes += o.severity_changes;
            totals.cvss_changes += o.cvss_changes;
            latest = latest.max(page.timestamp);

            let next = start_index + page.items.len() as u64 + page.rejected as u64;
            if next < page.total_results && !page.items.is_empty() {
                state["start_index"] = json!(next);
            } else if incremental {
                let (_, to) = window.context("window")?;
                state = json!({ "mode": "incremental", "last_modified": to.unix_timestamp() });
                if to >= now {
                    cves::save_progress(&self.pool, code, &state).await?;
                    break;
                }
            } else {
                // Full load done: continue incrementally from when it started,
                // with an hour of overlap for records modified meanwhile.
                let started = ts(&state, "started_at").unwrap_or(now) - time::Duration::hours(1);
                state = json!({ "mode": "incremental", "last_modified": started.unix_timestamp() });
            }
            cves::save_progress(&self.pool, code, &state).await?;
        }
        Ok(RunOutcome {
            records: Some(records),
            data_version: latest.map(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .unwrap_or_default()
            }),
            cursor: state,
            detail: json!({ "pages": pages, "new_cves": totals.new_cves, "updated": totals.updated,
                "newly_published": totals.newly_published, "severity_changes": totals.severity_changes,
                "cvss_changes": totals.cvss_changes, "more_pending": more }),
            // Continue a long initial load soon instead of waiting the interval.
            next_run_in_secs: more.then_some(60),
        })
    }

    /// OSV: the first run (or one after a long gap) loads `all.zip`; later
    /// runs read `modified_id.csv` and fetch only the changed records.
    /// Cursor: `{"mode":"incremental","last_modified":"<RFC 3339>"}`.
    async fn run_osv(
        &self,
        feed: &Feed,
        eco: Ecosystem,
        cursor: Value,
    ) -> anyhow::Result<RunOutcome> {
        let since = cursor
            .get("last_modified")
            .and_then(Value::as_str)
            .and_then(|s| {
                time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
            });
        let Some(since) = since else {
            return self.osv_full(feed, eco, false).await;
        };
        let index_url = eco.index_url(&feed.url);
        let index = match self
            .fetcher
            .get(&index_url, &Validators::default())
            .await
            .context("downloading OSV index")?
        {
            Fetched::Body { bytes, .. } => {
                String::from_utf8(bytes).context("OSV index is not UTF-8")?
            }
            Fetched::NotModified => bail!("unexpected 304 for OSV index"),
        };
        let changed = osv::modified_since(&index, since).context("parsing OSV index")?;
        if changed.len() > self.osv.max_incremental_records as usize {
            tracing::info!(
                provider = feed.provider.code(),
                changed = changed.len(),
                "many changes; reloading archive"
            );
            return self.osv_full(feed, eco, true).await;
        }
        let newest = changed.first().map(|(t, _)| *t).unwrap_or(since);
        let mut batch = Vec::new();
        let mut totals = cves::OsvOutcome::default();
        let (mut parsed, mut missing) = (0i64, 0u64);
        for (n, (_, id)) in changed.iter().enumerate() {
            let Some(url) = eco.record_url(&feed.url, id) else {
                continue;
            };
            if n > 0 {
                tokio::time::sleep(self.osv.request_interval).await;
            }
            match self.fetcher.get(&url, &Validators::default()).await {
                Ok(Fetched::Body { bytes, .. }) => {
                    parsed += 1;
                    if let Some(a) =
                        osv::parse_record(&bytes).with_context(|| format!("parsing {id}"))?
                    {
                        batch.push(a);
                    }
                }
                // Index entries can outlive deleted records.
                Err(invoker_cve_intelligence::fetch::FetchError::Status(404)) => missing += 1,
                Ok(Fetched::NotModified) => {}
                Err(e) => return Err(anyhow::Error::new(e).context(format!("downloading {id}"))),
            }
            if batch.len() >= OSV_BATCH {
                self.apply_osv_batch(feed, &mut batch, true, &mut totals)
                    .await?;
            }
        }
        self.apply_osv_batch(feed, &mut batch, true, &mut totals)
            .await?;
        let version = rfc3339(newest);
        Ok(RunOutcome {
            records: Some(parsed),
            data_version: Some(version.clone()),
            cursor: json!({ "mode": "incremental", "last_modified": version }),
            detail: json!({ "mode": "incremental", "changed_in_index": changed.len(), "missing": missing,
                "outcome": totals }),
            next_run_in_secs: None,
        })
    }

    async fn osv_full(
        &self,
        feed: &Feed,
        eco: Ecosystem,
        record_changes: bool,
    ) -> anyhow::Result<RunOutcome> {
        let url = eco.archive_url(&feed.url);
        let mut file = tempfile::tempfile().context("creating temporary file for OSV archive")?;
        let size = match self
            .fetcher
            .download_to(
                &url,
                &Validators::default(),
                &mut file,
                self.osv.max_archive_bytes,
            )
            .await
            .context("downloading OSV archive")?
        {
            Downloaded::Written { bytes, .. } => bytes,
            Downloaded::NotModified => bail!("unexpected 304 for OSV archive"),
        };
        // Parse on a blocking thread; apply batches here as they arrive.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<OsvAdvisory>>(2);
        let reader = tokio::task::spawn_blocking(move || -> anyhow::Result<(usize, usize)> {
            let mut batch = Vec::with_capacity(OSV_BATCH);
            let mut errors = 0usize;
            let total = osv::for_each_record(std::io::BufReader::new(file), |bytes| {
                match osv::parse_record(bytes) {
                    Ok(Some(a)) => batch.push(a),
                    Ok(None) => {}
                    Err(e) => {
                        errors += 1;
                        tracing::debug!(error = %e, "skipping invalid OSV record");
                    }
                }
                if batch.len() >= OSV_BATCH && tx.blocking_send(std::mem::take(&mut batch)).is_err()
                {
                    return Err(invoker_cve_intelligence::ParseError::Malformed(
                        "consumer stopped".into(),
                    ));
                }
                Ok(())
            })?;
            if !batch.is_empty() {
                let _ = tx.blocking_send(batch);
            }
            Ok((total, errors))
        });
        let mut totals = cves::OsvOutcome::default();
        let mut newest: Option<time::OffsetDateTime> = None;
        let mut kept = 0i64;
        while let Some(mut batch) = rx.recv().await {
            kept += batch
                .iter()
                .filter(|a| a.withdrawn.is_some() || !a.affected.is_empty())
                .count() as i64;
            newest = newest.max(batch.iter().map(|a| a.modified).max());
            self.apply_osv_batch(feed, &mut batch, record_changes, &mut totals)
                .await?;
        }
        let (total, errors) = reader.await.context("archive reader panicked")??;
        if total == 0 {
            bail!("OSV archive contains no records");
        }
        if errors * 100 > total {
            bail!("{errors} of {total} OSV records failed validation");
        }
        let newest = newest
            .filter(|_| kept > 0)
            .context("archive has no records for supported releases")?;
        let version = rfc3339(newest);
        Ok(RunOutcome {
            records: Some(kept),
            data_version: Some(version.clone()),
            cursor: json!({ "mode": "incremental", "last_modified": version }),
            detail: json!({ "mode": "full", "archive_bytes": size, "archive_records": total,
                "invalid_records": errors, "outcome": totals }),
            next_run_in_secs: None,
        })
    }

    /// Oracle ELSA: one OVAL file per release. An advisory can appear in
    /// several files, so whenever any file changed, all are parsed and
    /// merged before anything is applied. A file that fails to download or
    /// parse fails the run and leaves stored data as it was.
    async fn run_oracle(&self, feed: &Feed, cursor: Value) -> anyhow::Result<RunOutcome> {
        let stored: std::collections::BTreeMap<String, Validators> =
            serde_json::from_value(cursor.get("http").cloned().unwrap_or(Value::Null))
                .unwrap_or_default();
        let mut files = Vec::new();
        let mut any_changed = false;
        for &release in oracle::SUPPORTED_RELEASES {
            let key = release.to_string();
            let url = oracle::feed_url(&feed.url, release);
            let validators = stored.get(&key).cloned().unwrap_or_default();
            let (file, validators, changed) = self
                .oracle_download(&url, &validators)
                .await
                .with_context(|| format!("downloading Oracle Linux {release} OVAL"))?;
            any_changed |= changed;
            files.push((release, file, validators));
        }
        if !any_changed {
            return Ok(RunOutcome {
                records: None,
                data_version: None,
                cursor,
                detail: json!({ "not_modified": true }),
                next_run_in_secs: None,
            });
        }
        let mut http = serde_json::Map::new();
        let mut readable = Vec::new();
        for (release, file, validators) in files {
            let file = match file {
                Some(f) => f,
                // Unchanged, but needed for the merge: fetch it again.
                None => {
                    let url = oracle::feed_url(&feed.url, release);
                    self.oracle_download(&url, &Validators::default())
                        .await
                        .with_context(|| format!("downloading Oracle Linux {release} OVAL"))?
                        .0
                        .context("unexpected 304 for an unconditional request")?
                }
            };
            http.insert(release.to_string(), serde_json::to_value(&validators)?);
            readable.push((release, file));
        }
        let max = self.max_bytes;
        let (definitions, per_release, mut advisories) =
            tokio::task::spawn_blocking(move || -> anyhow::Result<_> {
                let mut all = Vec::new();
                let mut definitions = 0usize;
                let mut per_release = serde_json::Map::new();
                for (release, file) in readable {
                    let (n, list) = oracle::parse_bz2(std::io::BufReader::new(file), max)
                        .with_context(|| format!("parsing Oracle Linux {release} OVAL"))?;
                    if n == 0 {
                        bail!("Oracle Linux {release} OVAL has no definitions");
                    }
                    definitions += n;
                    per_release.insert(release.to_string(), json!(list.len()));
                    all.extend(list);
                }
                Ok((definitions, per_release, oracle::merge(all)))
            })
            .await
            .context("OVAL parser panicked")??;
        let prev = cves::advisory_count(&self.pool, feed.provider.code()).await?;
        let records = advisories.len() as i64;
        if prev >= 100 && (records as f64) < prev as f64 * SHRINK_GUARD {
            bail!(
                "feed shrank from {prev} to {records} advisories; refusing to apply (previous data kept)"
            );
        }
        if advisories.is_empty() {
            bail!("Oracle OVAL feed has no advisories for supported releases");
        }
        let newest = advisories.iter().map(|a| a.modified).max();
        let mut totals = cves::OsvOutcome::default();
        // Keep change history quiet on the very first load.
        let record_changes = prev > 0;
        while !advisories.is_empty() {
            let take = advisories.len().min(OSV_BATCH);
            let mut batch: Vec<OsvAdvisory> = advisories.drain(..take).collect();
            self.apply_osv_batch(feed, &mut batch, record_changes, &mut totals)
                .await?;
        }
        Ok(RunOutcome {
            records: Some(records),
            data_version: newest.map(rfc3339),
            cursor: json!({ "http": http }),
            detail: json!({ "definitions": definitions, "advisories_per_release": per_release,
                "outcome": totals }),
            next_run_in_secs: None,
        })
    }

    /// Download one OVAL file to a temporary file. `None` means unchanged.
    async fn oracle_download(
        &self,
        url: &str,
        validators: &Validators,
    ) -> anyhow::Result<(Option<std::fs::File>, Validators, bool)> {
        use std::io::Seek;
        let mut file = tempfile::tempfile().context("creating temporary file")?;
        match self
            .fetcher
            .download_to(url, validators, &mut file, self.max_bytes)
            .await?
        {
            Downloaded::NotModified => Ok((None, validators.clone(), false)),
            Downloaded::Written { validators, .. } => {
                file.rewind()?;
                Ok((Some(file), validators, true))
            }
        }
    }

    async fn apply_osv_batch(
        &self,
        feed: &Feed,
        batch: &mut Vec<OsvAdvisory>,
        record_changes: bool,
        totals: &mut cves::OsvOutcome,
    ) -> anyhow::Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let rows: Vec<cves::OsvRecord<'_>> = batch
            .iter()
            .map(|a| cves::OsvRecord {
                id: &a.id,
                summary: a.summary.as_deref(),
                details: a.details.as_deref(),
                url: a.url.as_deref(),
                severity: a.severity,
                published: a.published,
                modified: a.modified,
                withdrawn: a.withdrawn,
                cve_ids: &a.cve_ids,
                packages: a
                    .affected
                    .iter()
                    .map(|p| cves::OsvPackage {
                        distro: p.distro,
                        distro_version: &p.distro_version,
                        package: &p.package,
                        fixed_version: p.fixed.as_deref(),
                    })
                    .collect(),
            })
            .collect();
        let mut tx = self.pool.begin().await?;
        let o = cves::apply_osv(&mut tx, feed.provider.code(), &rows, record_changes).await?;
        tx.commit().await?;
        totals.changed += o.changed;
        totals.new_advisories += o.new_advisories;
        totals.withdrawn += o.withdrawn;
        totals.packages += o.packages;
        totals.new_fixes += o.new_fixes;
        drop(rows);
        batch.clear();
        Ok(())
    }

    /// Force an immediate run of one provider (CLI `sync`).
    pub async fn run_now(&self, feed: &Feed) -> anyhow::Result<RunOutcome> {
        if !cves::request_sync(&self.pool, feed.provider.code()).await? {
            bail!("provider {} is disabled", feed.provider);
        }
        self.run_if_due(feed)
            .await?
            .with_context(|| format!("provider {} is already running elsewhere", feed.provider))
    }
}

/// Poll every provider until `stop` flips. Providers run concurrently so a
/// large download cannot delay a small one; a run in progress at shutdown is
/// abandoned (its transaction rolls back) and recorded as interrupted.
/// Whether a successful run changed data that vulnerability findings are
/// derived from, so every host must be reassessed.
fn affects_assessments(provider: Provider, detail: &Value) -> bool {
    matches!(provider, Provider::Osv(_) | Provider::OracleElsa)
        && detail["outcome"]["changed"].as_i64().is_some_and(|n| n > 0)
}

pub async fn run_scheduler(syncer: Syncer, feeds: Vec<Feed>, stop: watch::Receiver<bool>) {
    let mut tasks = Vec::new();
    for feed in feeds.into_iter().filter(|f| f.enabled) {
        let syncer = syncer.clone();
        let mut stop = stop.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                if *stop.borrow() {
                    break;
                }
                match syncer.claim(&feed).await {
                    Ok(Some(cursor)) => {
                        let started = std::time::Instant::now();
                        tokio::select! {
                            // Errors are already logged and recorded by `execute`.
                            _ = syncer.execute(&feed, cursor) => {}
                            _ = stop.changed() => {
                                let ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
                                if let Err(e) = cves::finish_failure(&syncer.pool, feed.provider.code(), ms,
                                    "interrupted by worker shutdown").await {
                                    tracing::warn!(error = %e, "could not record interrupted run");
                                }
                                break;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!(provider = feed.provider.code(), error = %e, "could not claim run"),
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                    _ = stop.changed() => break,
                }
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
}

fn nvd_record(c: &nvd::NvdCve) -> cves::NvdRecord<'_> {
    cves::NvdRecord {
        cve_id: &c.id,
        description: c.description.as_deref(),
        published: c.published,
        modified: c.last_modified,
        status: c.status.as_deref(),
        cvss_version: c.cvss.as_ref().map(|x| x.version.as_str()),
        cvss_score: c.cvss.as_ref().map(|x| x.score),
        cvss_vector: c.cvss.as_ref().and_then(|x| x.vector.as_deref()),
        severity: c.cvss.as_ref().and_then(|x| x.severity.as_deref()),
        cvss_source: c.cvss.as_ref().and_then(|x| x.source.as_deref()),
        cvss_metrics: &c.all_scores,
        cwes: &c.cwes,
        cpes: &c.cpes,
        references: c
            .references
            .iter()
            .map(|r| cves::NvdReference {
                url: &r.url,
                source: r.source.as_deref(),
                tags: &r.tags,
            })
            .collect(),
    }
}

fn rfc3339(t: time::OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}
