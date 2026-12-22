-- Module stream (`name:stream`) an installed RPM was built for; NULL for
-- non-modular packages and for agents that do not report it.
ALTER TABLE package_inventory ADD COLUMN module TEXT;
-- Matching rules changed: re-assess every host with the new rules.
UPDATE agents SET assessment_requested_at = now() WHERE status = 'active';
