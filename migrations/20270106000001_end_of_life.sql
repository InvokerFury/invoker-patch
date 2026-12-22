-- Vendor support end dates, so hosts that no longer receive security fixes
-- are visible even when no advisory mentions them. Reference data: update it
-- with a new migration when a vendor changes its policy.

-- support_ends: last day of regular security updates without a paid add-on
-- (Debian: end of LTS). extended_*: a separate subscription that continues
-- them; the platform cannot tell whether a host has it.
-- Sources (December 2026): vendor life cycle pages as collected by
-- https://endoflife.date (MIT).
CREATE TABLE os_lifecycle (
    distro_id        TEXT NOT NULL,
    -- Major version; YY.MM for Ubuntu.
    release          TEXT NOT NULL,
    support_ends     DATE NOT NULL,
    extended_ends    DATE,
    extended_program TEXT,
    PRIMARY KEY (distro_id, release)
);
INSERT INTO os_lifecycle (distro_id, release, support_ends, extended_ends, extended_program) VALUES
    ('rhel', '7', '2024-06-30', '2029-05-31', 'Red Hat ELS add-on'),
    ('rhel', '8', '2029-05-31', '2033-05-31', 'Red Hat ELS add-on'),
    ('rhel', '9', '2032-05-31', '2036-05-31', 'Red Hat ELS add-on'),
    ('rhel', '10', '2035-05-31', '2039-05-31', 'Red Hat ELS add-on'),
    ('rocky', '8', '2029-05-31', NULL, NULL),
    ('rocky', '9', '2032-05-31', NULL, NULL),
    ('rocky', '10', '2035-05-31', NULL, NULL),
    ('almalinux', '8', '2029-05-31', NULL, NULL),
    ('almalinux', '9', '2032-05-31', NULL, NULL),
    ('almalinux', '10', '2035-05-31', NULL, NULL),
    ('ol', '7', '2024-12-31', '2029-07-31', 'Oracle Extended Support'),
    ('ol', '8', '2029-07-31', '2032-07-31', 'Oracle Extended Support'),
    ('ol', '9', '2032-06-30', '2035-06-30', 'Oracle Extended Support'),
    ('ol', '10', '2035-06-30', '2038-06-30', 'Oracle Extended Support'),
    ('centos', '7', '2024-06-30', NULL, NULL),
    ('centos', '8', '2024-05-31', NULL, NULL),
    ('centos', '9', '2027-05-31', NULL, NULL),
    ('centos', '10', '2030-05-31', NULL, NULL),
    ('debian', '9', '2022-07-01', '2027-06-30', 'Debian ELTS (third party)'),
    ('debian', '10', '2024-06-30', '2029-06-30', 'Debian ELTS (third party)'),
    ('debian', '11', '2026-08-31', '2031-06-30', 'Debian ELTS (third party)'),
    ('debian', '12', '2028-06-30', '2033-06-30', 'Debian ELTS (third party)'),
    ('debian', '13', '2030-06-30', '2035-06-30', 'Debian ELTS (third party)'),
    ('ubuntu', '26.10', '2027-07-15', NULL, NULL),
    ('ubuntu', '26.04', '2031-05-29', '2036-04-23', 'Ubuntu Pro (ESM)'),
    ('ubuntu', '25.10', '2026-07-09', NULL, NULL),
    ('ubuntu', '25.04', '2026-01-15', NULL, NULL),
    ('ubuntu', '24.10', '2025-07-10', NULL, NULL),
    ('ubuntu', '24.04', '2029-05-31', '2034-04-25', 'Ubuntu Pro (ESM)'),
    ('ubuntu', '23.10', '2024-07-12', NULL, NULL),
    ('ubuntu', '23.04', '2024-01-20', NULL, NULL),
    ('ubuntu', '22.10', '2023-07-20', NULL, NULL),
    ('ubuntu', '22.04', '2027-06-01', '2032-04-21', 'Ubuntu Pro (ESM)'),
    ('ubuntu', '20.04', '2025-05-31', '2030-04-23', 'Ubuntu Pro (ESM)'),
    ('ubuntu', '18.04', '2023-05-31', '2028-04-26', 'Ubuntu Pro (ESM)'),
    ('ubuntu', '16.04', '2021-04-02', '2026-04-02', 'Ubuntu Pro (ESM)');

-- Red Hat Application Stream retirement dates (published per month; stored
-- as the month's last day). Rebuild distributions ship the same streams and
-- get their fixes from Red Hat. Streams without a published date (full life
-- and rolling streams) are not listed.
-- Source: https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle
CREATE TABLE module_lifecycle (
    os_major   TEXT NOT NULL,
    module     TEXT NOT NULL,
    retired_on DATE NOT NULL,
    PRIMARY KEY (os_major, module)
);
INSERT INTO module_lifecycle (os_major, module, retired_on) VALUES
    ('8', 'container-tools:1.0', '2021-05-31'),
    ('8', 'container-tools:2.0', '2022-05-31'),
    ('8', 'container-tools:3.0', '2023-05-31'),
    ('8', 'container-tools:4.0', '2024-05-31'),
    ('8', 'nodejs:10', '2021-04-30'),
    ('8', 'nodejs:12', '2022-04-30'),
    ('8', 'nodejs:14', '2023-04-30'),
    ('8', 'nodejs:16', '2024-04-30'),
    ('8', 'nodejs:18', '2025-04-30'),
    ('8', 'nodejs:20', '2026-04-30'),
    ('8', 'nodejs:22', '2027-04-30'),
    ('8', 'nodejs:24', '2028-04-30'),
    ('8', 'nodejs:26', '2029-04-30'),
    ('8', 'php:7.2', '2021-05-31'),
    ('8', 'php:7.3', '2021-11-30'),
    ('8', 'php:8.0', '2024-11-30'),
    ('8', 'php:8.2', '2029-05-31'),
    ('8', 'postgresql:9.6', '2021-11-30'),
    ('8', 'postgresql:10', '2024-05-31'),
    ('8', 'postgresql:13', '2026-05-31'),
    ('8', 'postgresql:15', '2028-05-31'),
    ('8', 'postgresql:16', '2029-05-31'),
    ('8', 'mariadb:10.5', '2026-05-31'),
    ('8', 'mariadb:10.11', '2028-05-31'),
    ('8', 'mysql:8.0', '2026-04-30'),
    ('8', 'nginx:1.14', '2021-05-31'),
    ('8', 'nginx:1.16', '2021-10-31'),
    ('8', 'nginx:1.18', '2022-11-30'),
    ('8', 'nginx:1.20', '2023-11-30'),
    ('8', 'nginx:1.22', '2025-11-30'),
    ('8', 'nginx:1.24', '2029-05-31'),
    ('8', 'redis:5', '2022-05-31'),
    ('8', 'ruby:2.6', '2022-03-31'),
    ('8', 'ruby:2.7', '2023-03-31'),
    ('8', 'ruby:3.0', '2024-03-31'),
    ('8', 'ruby:3.1', '2025-03-31'),
    ('8', 'ruby:3.3', '2027-03-31'),
    ('8', 'perl:5.24', '2021-05-31'),
    ('8', 'perl:5.30', '2023-11-30'),
    ('8', 'python27:2.7', '2024-06-30'),
    ('8', 'python38:3.8', '2023-05-31'),
    ('8', 'python39:3.9', '2025-11-30'),
    ('8', 'maven:3.5', '2022-05-31'),
    ('8', 'maven:3.6', '2023-04-30'),
    ('8', 'mercurial:4.8', '2022-11-30'),
    ('8', 'mercurial:6.2', '2025-11-30'),
    ('8', 'scala:2.10', '2023-05-31'),
    ('8', 'subversion:1.14', '2024-05-31'),
    ('8', 'swig:3.0', '2022-05-31'),
    ('8', 'swig:4.0', '2024-05-31'),
    ('8', 'swig:4.1', '2027-05-31'),
    ('9', 'mariadb:10.11', '2028-05-31'),
    ('9', 'mariadb:11.8', '2028-09-30'),
    ('9', 'maven:3.8', '2025-11-30'),
    ('9', 'maven:3.9', '2028-05-31'),
    ('9', 'mysql:8.4', '2029-04-30'),
    ('9', 'nginx:1.22', '2025-11-30'),
    ('9', 'nginx:1.24', '2027-05-31'),
    ('9', 'nginx:1.26', '2028-05-31'),
    ('9', 'nodejs:18', '2025-04-30'),
    ('9', 'nodejs:20', '2026-04-30'),
    ('9', 'nodejs:22', '2027-04-30'),
    ('9', 'nodejs:24', '2028-04-30'),
    ('9', 'nodejs:26', '2029-04-30'),
    ('9', 'php:8.1', '2025-05-31'),
    ('9', 'php:8.2', '2029-05-31'),
    ('9', 'php:8.3', '2029-05-31'),
    ('9', 'php:8.4', '2029-05-31'),
    ('9', 'postgresql:15', '2028-11-30'),
    ('9', 'postgresql:16', '2029-05-31'),
    ('9', 'postgresql:18', '2030-11-30'),
    ('9', 'ruby:3.1', '2025-03-31'),
    ('9', 'ruby:3.3', '2027-03-31'),
    ('9', 'ruby:4.0', '2029-03-31');

CREATE INDEX package_inventory_module_idx ON package_inventory (agent_id, module) WHERE module IS NOT NULL;

-- Support state per host; no row when the release is not listed.
CREATE VIEW host_os_support AS
SELECT a.id AS agent_id, l.support_ends, l.extended_ends, l.extended_program,
       CASE WHEN l.support_ends < current_date THEN 'ended'
            WHEN l.support_ends < current_date + 180 THEN 'ending_soon'
            ELSE 'supported' END AS state
FROM agents a
JOIN operating_systems os ON os.id = a.operating_system_id
JOIN os_lifecycle l ON l.distro_id = os.distro_id
    AND l.release = CASE WHEN os.distro_id = 'ubuntu' THEN os.version_id ELSE split_part(os.version_id, '.', 1) END;

-- Installed module streams that are past their retirement date.
CREATE VIEW host_retired_modules AS
SELECT DISTINCT a.id AS agent_id, l.module, l.retired_on
FROM agents a
JOIN operating_systems os ON os.id = a.operating_system_id
    AND os.distro_id IN ('rhel', 'rocky', 'almalinux', 'ol', 'centos')
JOIN module_lifecycle l ON l.os_major = split_part(os.version_id, '.', 1) AND l.retired_on < current_date
JOIN package_inventory p ON p.agent_id = a.id AND p.module = l.module;
