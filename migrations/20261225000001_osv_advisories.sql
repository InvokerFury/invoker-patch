-- Sprint 4: distribution security advisories (OSV export of Debian, Ubuntu,
-- Red Hat, Rocky Linux and AlmaLinux data). Untrusted feed data.

-- Sprint 3 created vendor_advisories for advisory ids reported by agents.
-- Feed-sourced advisories fill in the descriptive columns.
ALTER TABLE vendor_advisories
    ADD COLUMN summary       TEXT,
    ADD COLUMN details       TEXT,
    ADD COLUMN url           TEXT CHECK (url IS NULL OR (url ~ '^https://' AND length(url) <= 2000)),
    ADD COLUMN published_at  TIMESTAMPTZ,
    ADD COLUMN modified_at   TIMESTAMPTZ,
    ADD COLUMN withdrawn_at  TIMESTAMPTZ,
    ADD COLUMN cve_ids       TEXT[] NOT NULL DEFAULT '{}';
-- `source` is 'agent' for ids only seen in agent reports, otherwise the
-- provider that wrote the descriptive columns (e.g. osv_redhat).
CREATE INDEX vendor_advisories_cves_idx ON vendor_advisories USING gin (cve_ids);
CREATE INDEX vendor_advisories_source_idx ON vendor_advisories (source, modified_at DESC);

-- Packages an advisory covers per supported release. fixed_version NULL
-- means the vendor lists the package as affected with no fix yet.
CREATE TABLE advisory_packages (
    advisory_id     TEXT NOT NULL REFERENCES vendor_advisories(id) ON DELETE CASCADE,
    distro          TEXT NOT NULL CHECK (distro IN ('debian', 'ubuntu', 'rhel', 'rocky', 'almalinux')),
    distro_version  TEXT NOT NULL,
    package         TEXT NOT NULL,
    fixed_version   TEXT,
    PRIMARY KEY (advisory_id, distro, distro_version, package)
);
-- Sprint 5 looks up (distro, release, package) from host inventory.
CREATE INDEX advisory_packages_lookup_idx ON advisory_packages (distro, distro_version, package);
