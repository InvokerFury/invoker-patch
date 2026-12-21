-- Sprint 4: NVD CVE API 2.0 fields. All values are untrusted feed data.

ALTER TABLE cves
    ADD COLUMN nvd_status     TEXT,
    -- Who produced cvss_* (NVD primary score, or a CNA's secondary score).
    ADD COLUMN cvss_source    TEXT,
    -- Every published score with version, vector, severity, source and type.
    ADD COLUMN cvss_metrics   JSONB NOT NULL DEFAULT '[]',
    ADD COLUMN cwes           TEXT[] NOT NULL DEFAULT '{}',
    -- CPE 2.3 match criteria flagged vulnerable (capped at 500 per CVE).
    ADD COLUMN cpes           TEXT[] NOT NULL DEFAULT '{}';

CREATE INDEX cves_published_idx ON cves (published_at DESC NULLS LAST);

-- References (vendor advisories, exploits, patches), replaced whenever NVD
-- modifies the CVE. Capped at 100 per CVE.
CREATE TABLE cve_references (
    cve_id  TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
    url     TEXT NOT NULL CHECK (url ~ '^https?://' AND length(url) <= 2000),
    source  TEXT,
    tags    TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (cve_id, url)
);
CREATE INDEX cve_references_exploit_idx ON cve_references (cve_id) WHERE 'Exploit' = ANY(tags);
