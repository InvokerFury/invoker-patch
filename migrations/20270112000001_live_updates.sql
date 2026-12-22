-- Tell the API that something changed, so open dashboards can reload it.
-- The payload is only a topic name, never data. Row triggers with a WHEN
-- clause, because statement triggers also fire when no row changed, and
-- because heartbeats update `agents` constantly and must not notify.
-- PostgreSQL sends equal notifications of one transaction once.
CREATE FUNCTION notify_live() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('invoker_live', TG_ARGV[0]);
    RETURN NULL;
END $$;

CREATE TRIGGER live_hosts_insert AFTER INSERT ON agents
    FOR EACH ROW EXECUTE FUNCTION notify_live('hosts');
CREATE TRIGGER live_hosts_update AFTER UPDATE ON agents FOR EACH ROW
    WHEN ((OLD.last_inventory_at, OLD.status, OLD.criticality, OLD.environment, OLD.reboot_required)
        IS DISTINCT FROM (NEW.last_inventory_at, NEW.status, NEW.criticality, NEW.environment, NEW.reboot_required))
    EXECUTE FUNCTION notify_live('hosts');
CREATE TRIGGER live_vulnerabilities AFTER UPDATE ON agents FOR EACH ROW
    WHEN (OLD.assessed_at IS DISTINCT FROM NEW.assessed_at)
    EXECUTE FUNCTION notify_live('vulnerabilities');

CREATE TRIGGER live_patch_jobs_insert AFTER INSERT ON patch_jobs
    FOR EACH ROW EXECUTE FUNCTION notify_live('patch_jobs');
CREATE TRIGGER live_patch_jobs_update AFTER UPDATE ON patch_jobs FOR EACH ROW
    WHEN (OLD.* IS DISTINCT FROM NEW.*) EXECUTE FUNCTION notify_live('patch_jobs');
CREATE TRIGGER live_patch_targets AFTER UPDATE ON patch_job_targets FOR EACH ROW
    WHEN (OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION notify_live('patch_jobs');

CREATE TRIGGER live_alerts_insert AFTER INSERT ON alert_events
    FOR EACH ROW EXECUTE FUNCTION notify_live('alerts');
CREATE TRIGGER live_alerts_update AFTER UPDATE ON alert_events FOR EACH ROW
    WHEN ((OLD.state, OLD.severity, OLD.title) IS DISTINCT FROM (NEW.state, NEW.severity, NEW.title))
    EXECUTE FUNCTION notify_live('alerts');

CREATE TRIGGER live_intel_insert AFTER INSERT ON cve_sources
    FOR EACH ROW EXECUTE FUNCTION notify_live('intel');
CREATE TRIGGER live_intel_update AFTER UPDATE ON cve_sources FOR EACH ROW
    WHEN ((OLD.status, OLD.last_success_at) IS DISTINCT FROM (NEW.status, NEW.last_success_at))
    EXECUTE FUNCTION notify_live('intel');
CREATE TRIGGER live_integrations_insert AFTER INSERT ON integrations
    FOR EACH ROW EXECUTE FUNCTION notify_live('integrations');
CREATE TRIGGER live_integrations_update AFTER UPDATE ON integrations FOR EACH ROW
    WHEN ((OLD.status, OLD.enabled, OLD.last_success_at) IS DISTINCT FROM (NEW.status, NEW.enabled, NEW.last_success_at))
    EXECUTE FUNCTION notify_live('integrations');
