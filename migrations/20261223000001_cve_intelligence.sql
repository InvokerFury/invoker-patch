-- Sprint 4: centrally collected vulnerability intelligence.
-- Everything here comes from external feeds and is untrusted text: it is
-- stored and displayed, never interpreted or executed.

-- One row per CVE. Source scores are kept as published; the platform's own
-- risk score (Sprint 5) is stored separately.
CREATE TABLE cves (
    id                 TEXT PRIMARY KEY CHECK (id ~ '^CVE-[0-9]{4}-[0-9]{4,19}$'),
    description        TEXT,
    published_at       TIMESTAMPTZ,
    modified_at        TIMESTAMPTZ,
    cvss_version       TEXT,
    cvss_score         NUMERIC(3,1) CHECK (cvss_score BETWEEN 0 AND 10),
    cvss_vector        TEXT,
    severity           TEXT CHECK (severity IN ('critical', 'high', 'medium', 'low', 'none')),
    epss_score         REAL CHECK (epss_score BETWEEN 0 AND 1),
    epss_percentile    REAL CHECK (epss_percentile BETWEEN 0 AND 1),
    epss_date          DATE,
    kev                BOOLEAN NOT NULL DEFAULT false,
    kev_date_added     DATE,
    kev_due_date       DATE,
    kev_ransomware     BOOLEAN,
    kev_vendor         TEXT,
    kev_product        TEXT,
    kev_name           TEXT,
    kev_required_action TEXT,
    -- Providers that contributed to this row, e.g. {kev,epss,nvd}.
    sources            TEXT[] NOT NULL DEFAULT '{}',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX cves_kev_idx ON cves (kev_date_added DESC) WHERE kev;
CREATE INDEX cves_epss_idx ON cves (epss_score DESC NULLS LAST);
CREATE INDEX cves_severity_idx ON cves (severity, cvss_score DESC NULLS LAST);
CREATE INDEX cves_modified_idx ON cves (modified_at DESC NULLS LAST);

-- Material changes only (KEV inclusion/removal, severity, CVSS, EPSS moves
-- of at least 0.1). Retention: see docs/operations/retention.md.
CREATE TABLE cve_history (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id      TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    changed_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    source      TEXT NOT NULL,
    field       TEXT NOT NULL,
    old_value   TEXT,
    new_value   TEXT
);
CREATE INDEX cve_history_cve_idx ON cve_history (cve_id, changed_at DESC);
CREATE INDEX cve_history_brin ON cve_history USING brin (changed_at);

-- Synchronisation state per provider. A failed run never clears data; it
-- only updates the attempt fields so freshness stays truthful.
CREATE TABLE cve_sources (
    provider             TEXT PRIMARY KEY,
    display_name         TEXT NOT NULL,
    enabled              BOOLEAN NOT NULL DEFAULT true,
    interval_secs        INTEGER NOT NULL CHECK (interval_secs >= 60),
    status               TEXT NOT NULL DEFAULT 'never' CHECK (status IN ('never', 'running', 'ok', 'failed')),
    last_attempt_at      TIMESTAMPTZ,
    last_success_at      TIMESTAMPTZ,
    last_duration_ms     BIGINT,
    last_records         BIGINT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_error           TEXT,
    -- Provider-specific incremental state (e.g. NVD lastModified window, KEV catalogVersion).
    cursor               JSONB NOT NULL DEFAULT '{}',
    -- Published data version (KEV catalogVersion, EPSS score date).
    data_version         TEXT,
    next_run_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
