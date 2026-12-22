-- Oracle Linux advisories (ELSA) are stored under their own distro code so
-- Oracle hosts are matched against Oracle's builds, not Red Hat's.
ALTER TABLE advisory_packages DROP CONSTRAINT advisory_packages_distro_check;
ALTER TABLE advisory_packages ADD CONSTRAINT advisory_packages_distro_check
    CHECK (distro IN ('debian', 'ubuntu', 'rhel', 'rocky', 'almalinux', 'ol'));
