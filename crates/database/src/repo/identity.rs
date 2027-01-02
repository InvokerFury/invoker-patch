//! Which machine a host is: copies of its identity, what it shares with other
//! hosts, and how that changed.

use invoker_agent_protocol::{HostFacts, Instance, identity::valid_machine_id};
use serde::Serialize;
use sqlx::{FromRow, PgExecutor, PgPool, Postgres, Transaction};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::{DbError, DbResult};

/// Rows of other systems kept per host and state.
const KEEP: i64 = 20;
/// New copies per host and day that are reported, and, with a certificate
/// that no longer works, stored. Each boot of a copy is a new one.
const NEW_COPIES_PER_DAY: i64 = 5;

#[derive(Clone, Debug, FromRow)]
struct Row {
    id: Uuid,
    boot_id: Uuid,
    machine_id: String,
    vm_uuid: Option<Uuid>,
    hostname: Option<String>,
    name_key: String,
    state: String,
    confirmed: bool,
    refused_at: Option<OffsetDateTime>,
}

/// Containers on one machine share its boot id; only the name differs.
pub(super) fn name_key(i: &Instance) -> &str {
    match i.vm_uuid {
        Some(_) => "",
        None => i.hostname.as_deref().unwrap_or(""),
    }
}

impl Row {
    fn is(&self, i: &Instance) -> bool {
        self.boot_id == i.boot_id && self.machine_id == i.machine_id && self.name_key == name_key(i)
    }

    fn other_vm(&self, i: &Instance) -> bool {
        matches!((self.vm_uuid, i.vm_uuid), (Some(a), Some(b)) if a != b)
    }

    fn other_name(&self, i: &Instance) -> bool {
        matches!((&self.hostname, &i.hostname), (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b))
    }

    fn shared_vm(&self, i: &Instance) -> bool {
        self.vm_uuid.is_some() && self.vm_uuid == i.vm_uuid
    }

    /// Probably not the machine of this row, rather than a reboot of it. With
    /// the same UUID another name is a new name: a clone that even has the
    /// same UUID is found when the original reports again.
    fn differs(&self, i: &Instance) -> bool {
        self.other_vm(i) || (!self.shared_vm(i) && self.other_name(i))
    }

    /// A later boot of the machine in this row, as far as that can be told.
    fn same_machine(&self, i: &Instance) -> bool {
        !self.other_vm(i) && !self.other_name(i) && (self.shared_vm(i) || self.hostname.is_some())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    /// It is the system that holds the identity.
    Known,
    /// It holds the identity from now on.
    Take,
    /// Like `Take`, and the system before it turned out to be the copy.
    Return,
    Refuse {
        confirmed: bool,
    },
}

/// Who may use the identity of a host.
///
/// A new boot id alone is a reboot. A system that comes back after another one
/// took over shows that there are two, and the first one was right. A system
/// with another VM UUID (or, without UUIDs, another name) waits until the
/// present one is silent: a server that was moved then takes over by itself, a
/// copy does not.
fn decide(
    rows: &[Row],
    i: &Instance,
    last_seen: Option<OffsetDateTime>,
    now: OffsetDateTime,
    offline_after: Duration,
) -> Decision {
    let Some(current) = rows.iter().find(|r| r.state == "current") else {
        return Decision::Take;
    };
    if current.is(i) {
        return Decision::Known;
    }
    let alive = last_seen.is_some_and(|t| t > now - offline_after);
    match rows.iter().find(|r| r.is(i)) {
        // Within one boot it is one machine that got another name or
        // machine-id and then the earlier one again.
        Some(r) if r.state == "former" && current.boot_id == i.boot_id && !current.other_vm(i) => {
            if current.differs(i) && alive {
                Decision::Refuse { confirmed: false }
            } else {
                Decision::Take
            }
        }
        Some(r) if r.state == "former" => Decision::Return,
        Some(r) => {
            // The present one reported after this one had been refused.
            let confirmed =
                r.confirmed || (r.refused_at.zip(last_seen)).is_some_and(|(a, b)| b > a);
            if confirmed || alive {
                Decision::Refuse { confirmed }
            } else {
                Decision::Take
            }
        }
        None if known_copy(rows, i) => Decision::Refuse { confirmed: true },
        None if current.differs(i) && alive => Decision::Refuse { confirmed: false },
        None => Decision::Take,
    }
}

/// It is a copy that was found before, started again.
fn known_copy(rows: &[Row], i: &Instance) -> bool {
    let like = |state: &str| {
        rows.iter()
            .any(|r| r.state == state && (r.confirmed || state == "current") && r.same_machine(i))
    };
    like("refused") && !like("current")
}

async fn rows(tx: &mut Transaction<'_, Postgres>, agent_id: Uuid) -> DbResult<Vec<Row>> {
    Ok(sqlx::query_as(
        "SELECT id, boot_id, machine_id, vm_uuid, hostname, name_key, state, confirmed, refused_at \
         FROM agent_instances WHERE agent_id = $1",
    )
    .bind(agent_id)
    .fetch_all(&mut **tx)
    .await?)
}

/// Store the state of one system and forget the oldest ones.
async fn put(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    i: &Instance,
    client_ip: Option<&str>,
    serial: &str,
    state: &str,
    confirmed: bool,
) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO agent_instances AS n (agent_id, boot_id, machine_id, vm_uuid, hostname, name_key, client_ip, \
           state, confirmed, certificate_serial, refused_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, CASE WHEN $8 = 'refused' THEN now() END) \
         ON CONFLICT (agent_id, boot_id, machine_id, name_key) DO UPDATE SET vm_uuid = EXCLUDED.vm_uuid, \
           hostname = COALESCE(EXCLUDED.hostname, n.hostname), client_ip = COALESCE(EXCLUDED.client_ip, n.client_ip), \
           state = EXCLUDED.state, confirmed = EXCLUDED.confirmed, certificate_serial = EXCLUDED.certificate_serial, last_seen_at = now(), \
           refused_at = CASE WHEN EXCLUDED.state = 'refused' THEN COALESCE(n.refused_at, now()) END",
    )
    .bind(agent_id)
    .bind(i.boot_id)
    .bind(&i.machine_id)
    .bind(i.vm_uuid)
    .bind(i.hostname.as_deref())
    .bind(name_key(i))
    .bind(client_ip)
    .bind(state)
    .bind(confirmed)
    .bind(serial.trim_start_matches("00"))
    .execute(&mut **tx)
    .await?;
    // Per state: the earlier boots of the host show who was first.
    sqlx::query(
        "DELETE FROM agent_instances WHERE id IN (SELECT id FROM (SELECT id, row_number() OVER \
           (PARTITION BY state ORDER BY confirmed DESC, last_seen_at DESC) AS n \
           FROM agent_instances WHERE agent_id = $1 AND state <> 'current') o WHERE n > $2)",
    )
    .bind(agent_id)
    .bind(KEEP)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn retire_current(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    copy: bool,
) -> DbResult<()> {
    sqlx::query(
        "UPDATE agent_instances SET state = CASE WHEN $2 THEN 'refused' ELSE 'former' END, confirmed = $2, \
           refused_at = CASE WHEN $2 THEN now() END WHERE agent_id = $1 AND state = 'current'",
    )
    .bind(agent_id)
    .bind(copy)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn copies_today(tx: &mut Transaction<'_, Postgres>, agent_id: Uuid) -> DbResult<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM agent_instances WHERE agent_id = $1 AND state = 'refused' \
           AND first_seen_at > now() - interval '1 day'",
    )
    .bind(agent_id)
    .fetch_one(&mut **tx)
    .await?)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    Admitted,
    /// Another machine holds this identity. `new` on the first refusal, unless
    /// there were many today.
    Refused {
        new: bool,
    },
}

/// Decide about a system that is not the one that reported last. The lock on
/// the host makes several API servers decide one after another.
pub async fn admit(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    i: &Instance,
    client_ip: Option<&str>,
    serial_hex: &str,
    offline_after_secs: i64,
) -> DbResult<Admission> {
    let (last_seen, now): (Option<OffsetDateTime>, OffsetDateTime) =
        sqlx::query_as("SELECT last_seen_at, now() FROM agents WHERE id = $1 FOR UPDATE")
            .bind(agent_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(DbError::NotFound)?;
    let rows = rows(tx, agent_id).await?;
    let window = Duration::seconds(offline_after_secs);
    match decide(&rows, i, last_seen, now, window) {
        Decision::Known => Ok(Admission::Admitted),
        d @ (Decision::Take | Decision::Return) => {
            retire_current(tx, agent_id, d == Decision::Return).await?;
            put(tx, agent_id, i, client_ip, serial_hex, "current", false).await?;
            // It waited, and was started again in the meantime.
            for r in rows
                .iter()
                .filter(|r| r.state == "refused" && !r.confirmed && !r.is(i) && r.same_machine(i))
            {
                sqlx::query("DELETE FROM agent_instances WHERE id = $1")
                    .bind(r.id)
                    .execute(&mut **tx)
                    .await?;
            }
            Ok(Admission::Admitted)
        }
        Decision::Refuse { confirmed } => {
            let new = !rows.iter().any(|r| r.is(i) && r.state == "refused")
                && copies_today(tx, agent_id).await? < NEW_COPIES_PER_DAY;
            put(tx, agent_id, i, client_ip, serial_hex, "refused", confirmed).await?;
            Ok(Admission::Refused { new })
        }
    }
}

/// A certificate that was replaced is still in use. If that is on another
/// machine than the one that holds the identity now, it is a copy.
pub async fn note_outdated(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    serial_hex: &str,
    i: &Instance,
    client_ip: Option<&str>,
) -> DbResult<bool> {
    let replaced: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM agent_certificates c JOIN agents a ON a.id = c.agent_id \
         WHERE c.serial = $2 AND c.agent_id = $1 AND a.status = 'active' \
           AND c.revocation_reason IN ('superseded', 're-enrolled'))",
    )
    .bind(agent_id)
    .bind(serial_hex)
    .fetch_one(&mut **tx)
    .await?;
    if !replaced {
        return Ok(false);
    }
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 FOR UPDATE")
        .bind(agent_id)
        .execute(&mut **tx)
        .await?;
    let rows = rows(tx, agent_id).await?;
    let Some(current) = rows.iter().find(|r| r.state == "current") else {
        return Ok(false);
    };
    // The same machine before its agent was started again.
    if current.is(i) || (current.boot_id == i.boot_id && !current.differs(i)) {
        return Ok(false);
    }
    let new = !rows.iter().any(|r| r.is(i) && r.state == "refused");
    // The certificate gives no access, so it must not fill the tables either.
    if new && copies_today(tx, agent_id).await? >= NEW_COPIES_PER_DAY {
        return Ok(false);
    }
    put(tx, agent_id, i, client_ip, serial_hex, "refused", true).await?;
    Ok(new)
}

/// Whether a machine that proved to hold the key of a host may go on as that
/// host. A copy holds the key too: then the right machine is still there.
pub async fn may_continue(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    certificate_fingerprint: &str,
    i: Option<&Instance>,
    offline_after_secs: i64,
) -> DbResult<bool> {
    let host: Option<(String, bool)> = sqlx::query_as(
        "SELECT status, COALESCE(last_seen_at > now() - make_interval(secs => $2), false) \
         FROM agents WHERE id = $1 FOR UPDATE",
    )
    .bind(agent_id)
    .bind(offline_after_secs as f64)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((status, alive)) = host else {
        return Ok(false);
    };
    // A replaced certificate may come from an old backup, and one that was
    // revoked before the host was enrolled again from whoever it was revoked for.
    // But until the new one was used, its machine may not have received it.
    let usable: Option<Option<bool>> = sqlx::query_scalar(
        "SELECT CASE WHEN c.revoked_at IS NULL OR (c.revocation_reason = 'agent revoked' \
               AND a.status = 'revoked' AND c.revoked_at >= a.enrolled_at) THEN false \
             WHEN c.revocation_reason IN ('agent revoked', 're-enrolled') \
               AND (a.last_seen_at IS NULL OR a.last_seen_at <= a.enrolled_at) THEN true END \
         FROM agent_certificates c JOIN agents a ON a.id = c.agent_id \
         WHERE c.agent_id = $1 AND c.fingerprint_sha256 = $2",
    )
    .bind(agent_id)
    .bind(certificate_fingerprint)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(only_enrolled) = usable.flatten() else {
        return Ok(false);
    };
    let rows = rows(tx, agent_id).await?;
    let current = rows.iter().find(|r| r.state == "current");
    if only_enrolled {
        return Ok(current.zip(i).is_some_and(|(c, i)| c.is(i)));
    }
    if let Some(i) = i
        && (known_copy(&rows, i)
            || rows
                .iter()
                .any(|r| r.state == "refused" && r.confirmed && r.is(i)))
    {
        return Ok(false);
    }
    if status != "active" || !alive {
        return Ok(true);
    }
    Ok(match (current, i) {
        (Some(c), Some(i)) => {
            c.is(i)
                || (c.boot_id == i.boot_id
                    && (c.shared_vm(i) || (c.hostname.is_some() && !c.differs(i))))
        }
        // Its agent is too old to say which machine it runs on, and it is there.
        _ => false,
    })
}

/// The machine that just enrolled holds the identity of this host.
pub async fn enrolled(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    i: &Instance,
    client_ip: Option<&str>,
    serial_hex: &str,
) -> DbResult<()> {
    retire_current(tx, agent_id, false).await?;
    put(tx, agent_id, i, client_ip, serial_hex, "current", false).await?;
    // It was a copy of another host and is no longer, also as it was before it
    // was started again. If that was a third machine, it is refused again.
    sqlx::query(
        "UPDATE agent_instances SET state = 'separated' WHERE agent_id <> $1 AND state = 'refused' \
           AND ((boot_id = $2 AND machine_id = $3 AND name_key = $4) OR vm_uuid = $5 \
             OR ($5 IS NULL AND vm_uuid IS NULL AND machine_id = $3 AND lower(hostname) = lower($6))) \
           AND agent_id IN (SELECT id FROM agents)",
    )
    .bind(agent_id)
    .bind(i.boot_id)
    .bind(&i.machine_id)
    .bind(name_key(i))
    .bind(i.vm_uuid)
    .bind(i.hostname.as_deref())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn note_change(
    db: impl PgExecutor<'_>,
    agent_id: Uuid,
    field: &str,
    old: Option<&str>,
    new: Option<&str>,
) -> DbResult<()> {
    let short = |v: Option<&str>| v.map(|s| s.chars().take(1000).collect::<String>());
    sqlx::query(
        "INSERT INTO agent_identity_history (agent_id, field, old_value, new_value) VALUES ($1, $2, $3, $4)",
    )
    .bind(agent_id)
    .bind(field)
    .bind(short(old))
    .bind(short(new))
    .execute(db)
    .await?;
    Ok(())
}

#[derive(FromRow)]
struct Known {
    hostname: String,
    machine_id: String,
    vm_uuid: Option<Uuid>,
    macs: Option<serde_json::Value>,
}

fn joined(macs: &serde_json::Value) -> String {
    let list: Vec<&str> = macs
        .as_array()
        .map(|a| a.iter().filter_map(|m| m.as_str()).collect())
        .unwrap_or_default();
    list.join(", ")
}

/// Keep what the host says about itself and write down what changed. Call it
/// before the facts are replaced. Nothing here changes which host it is.
/// `from` is the system that sent it, if its agent says so.
pub async fn observe(
    tx: &mut Transaction<'_, Postgres>,
    agent_id: Uuid,
    f: &HostFacts,
    from: Option<&Instance>,
) -> DbResult<()> {
    let k: Known = sqlx::query_as(
        "SELECT hostname, machine_id, vm_uuid, facts->'identity'->'mac_addresses' AS macs FROM agents WHERE id = $1",
    )
    .bind(agent_id)
    .fetch_one(&mut **tx)
    .await?;
    if k.hostname != f.hostname {
        note_change(
            &mut **tx,
            agent_id,
            "hostname",
            Some(&k.hostname),
            Some(&f.hostname),
        )
        .await?;
    }
    if let Some(i) = from {
        // After a reboot with a new name it is still the same machine.
        sqlx::query(
            "UPDATE agent_instances SET hostname = $2 WHERE agent_id = $1 AND state = 'current' \
               AND boot_id = $3 AND machine_id = $4 AND name_key = $5 AND hostname IS DISTINCT FROM $2",
        )
        .bind(agent_id)
        .bind(&f.hostname)
        .bind(i.boot_id)
        .bind(&i.machine_id)
        .bind(name_key(i))
        .execute(&mut **tx)
        .await?;
    }
    let machine_id = f.machine_id.to_ascii_lowercase();
    if valid_machine_id(&machine_id) && machine_id != k.machine_id {
        note_change(
            &mut **tx,
            agent_id,
            "machine_id",
            Some(&k.machine_id),
            Some(&machine_id),
        )
        .await?;
        sqlx::query("UPDATE agents SET machine_id = $2 WHERE id = $1")
            .bind(agent_id)
            .bind(&machine_id)
            .execute(&mut **tx)
            .await?;
    }
    let Some(me) = &f.identity else {
        return Ok(());
    };
    let vm = me
        .vm_uuid
        .and_then(invoker_agent_protocol::identity::usable_vm_uuid);
    if vm != k.vm_uuid {
        // Learning it for the first time is no change.
        if let Some(old) = k.vm_uuid {
            let new = vm.map(|v| v.to_string());
            note_change(
                &mut **tx,
                agent_id,
                "vm_uuid",
                Some(&old.to_string()),
                new.as_deref(),
            )
            .await?;
        }
        sqlx::query("UPDATE agents SET vm_uuid = $2 WHERE id = $1")
            .bind(agent_id)
            .bind(vm)
            .execute(&mut **tx)
            .await?;
    }
    if let Some(old) = k.macs.as_ref().map(joined) {
        let new = me.mac_addresses.join(", ");
        if old != new {
            note_change(&mut **tx, agent_id, "mac_addresses", Some(&old), Some(&new)).await?;
        }
    }
    Ok(())
}

/// Write down that the host got another certificate.
pub async fn note_certificate(
    db: impl PgExecutor<'_>,
    agent_id: Uuid,
    fingerprint: &str,
) -> DbResult<()> {
    note_change(db, agent_id, "certificate", None, Some(fingerprint)).await
}

/// What hosts can share by mistake, as (kind, value of `a`, same value in `b`).
const SHARED: [(&str, &str, &str); 3] = [
    (
        "machine_id",
        "a.machine_id::text",
        "b.machine_id = a.machine_id",
    ),
    ("vm_uuid", "a.vm_uuid::text", "b.vm_uuid = a.vm_uuid"),
    (
        "hostname",
        "a.hostname_key",
        "b.hostname_key = a.hostname_key",
    ),
];

/// SQL for the identity health of the host `a`: `conflict` (another machine
/// uses its certificate), `warning` (it shares something with another host),
/// `unknown` (its agent is too old to tell), `ok`, or null when revoked.
pub fn health_sql() -> String {
    let shared: Vec<String> = SHARED
        .iter()
        .map(|(kind, value, same)| {
            format!(
                "(NOT ('{kind}:' || COALESCE({value}, '')) = ANY(a.identity_accepted) AND EXISTS (SELECT 1 FROM agents b \
                 WHERE b.tenant_id = a.tenant_id AND {same} AND b.id <> a.id AND b.status = 'active'))"
            )
        })
        .collect();
    format!(
        "(CASE WHEN a.status <> 'active' THEN NULL \
          WHEN EXISTS (SELECT 1 FROM agent_instances n WHERE n.agent_id = a.id AND {OPEN_COPY}) THEN 'conflict' \
          WHEN {} THEN 'warning' \
          WHEN a.facts->'identity' IS NULL THEN 'unknown' ELSE 'ok' END)",
        shared.join(" OR ")
    )
}

/// A copy `n` of the host `a` that tried to report since somebody looked at it.
const OPEN_COPY: &str = "n.state = 'refused' AND n.last_seen_at >= n.refused_at \
    AND (a.identity_reviewed_at IS NULL OR n.last_seen_at > a.identity_reviewed_at)";

/// Whether the certificate that the system `n` used still works.
const STILL_VALID: &str = "EXISTS (SELECT 1 FROM agent_certificates c WHERE c.agent_id = n.agent_id \
    AND c.serial = n.certificate_serial AND c.revoked_at IS NULL AND c.not_after > now())";

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Copy {
    pub id: Uuid,
    pub boot_id: Uuid,
    pub machine_id: String,
    pub vm_uuid: Option<Uuid>,
    pub hostname: Option<String>,
    /// Where its requests come from.
    pub client_ip: Option<String>,
    /// `refused`, or `separated` when it was enrolled as its own host.
    pub state: String,
    /// It was there at the same time as the host itself.
    pub confirmed: bool,
    /// Not looked at yet, see `POST /hosts/{id}/identity/review`.
    pub open: bool,
    /// Its certificate still works, so it can be made the host. Otherwise only
    /// a recovery token helps.
    pub adoptable: bool,
    #[serde(with = "time::serde::rfc3339")]
    pub first_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub last_seen_at: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct SharingHost {
    pub id: Uuid,
    pub hostname: String,
}

/// Something that several hosts have in common.
#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct Shared {
    /// `machine_id`, `vm_uuid` or `hostname`.
    pub kind: String,
    pub value: String,
    /// Somebody found it to be fine.
    pub accepted: bool,
    /// The other hosts, at most 50, as far as the user may see them.
    pub hosts: Vec<SharingHost>,
    /// How many other hosts there are in all.
    pub total: i64,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct IdentityChange {
    #[serde(with = "time::serde::rfc3339")]
    pub observed_at: OffsetDateTime,
    /// `hostname`, `machine_id`, `vm_uuid`, `mac_addresses` or `certificate`.
    pub field: String,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct Certificate {
    pub serial: String,
    pub fingerprint_sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
}

#[derive(Clone, Debug, Serialize, FromRow, utoipa::ToSchema)]
pub struct HostIdentityHead {
    /// Of the host and its agent: the id in the certificate.
    pub agent_id: Uuid,
    pub hostname: String,
    pub machine_id: String,
    pub vm_uuid: Option<Uuid>,
    /// `conflict`, `warning`, `unknown`, `ok`, or null when revoked.
    pub health: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub reviewed_at: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, Serialize, utoipa::ToSchema)]
pub struct IdentityReport {
    #[serde(flatten)]
    pub head: HostIdentityHead,
    /// Newest certificate that still works.
    pub certificate: Option<Certificate>,
    /// Boot id of the running system; null for agents before 0.11.
    pub boot_id: Option<Uuid>,
    /// Other machines that used the certificate of this host.
    pub copies: Vec<Copy>,
    pub shared: Vec<Shared>,
    /// Newest first, at most 100.
    pub history: Vec<IdentityChange>,
}

pub async fn report(pool: &PgPool, id: Uuid, allowed: Option<&[Uuid]>) -> DbResult<IdentityReport> {
    let head: HostIdentityHead = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.id AS agent_id, a.hostname, a.machine_id, a.vm_uuid, {} AS health, \
         a.identity_reviewed_at AS reviewed_at FROM agents a WHERE a.id = $1",
        health_sql()
    )))
    .bind(id)
    .fetch_optional(pool)
    .await?
    .ok_or(DbError::NotFound)?;
    let certificate = sqlx::query_as(
        "SELECT serial, fingerprint_sha256, not_after FROM agent_certificates \
         WHERE agent_id = $1 AND revoked_at IS NULL AND not_after > now() ORDER BY created_at DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let boot_id = sqlx::query_scalar(
        "SELECT boot_id FROM agent_instances WHERE agent_id = $1 AND state = 'current'",
    )
    .bind(id)
    .fetch_optional(pool)
    .await?;
    let copies = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT n.id, n.boot_id, n.machine_id, n.vm_uuid, n.hostname, n.client_ip, n.state, n.confirmed, \
           ({OPEN_COPY}) AS open, (n.state = 'refused' AND {STILL_VALID}) AS adoptable, n.first_seen_at, n.last_seen_at \
         FROM agent_instances n JOIN agents a ON a.id = n.agent_id \
         WHERE n.agent_id = $1 AND n.state IN ('refused', 'separated') ORDER BY n.last_seen_at DESC"
    )))
    .bind(id)
    .fetch_all(pool)
    .await?;
    let mut shared = Vec::new();
    // The names and conditions come from the constant above.
    for (kind, value, same) in SHARED {
        let found: Option<(String, bool, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT {value}, ('{kind}:' || {value}) = ANY(a.identity_accepted), \
             (SELECT count(*) FROM agents b WHERE b.tenant_id = a.tenant_id AND {same} AND b.id <> a.id AND b.status = 'active') \
             FROM agents a WHERE a.id = $1 AND a.status = 'active' AND {value} IS NOT NULL"
        )))
        .bind(id)
        .fetch_optional(pool)
        .await?;
        let Some((text, accepted, total)) = found.filter(|f| f.2 > 0) else {
            continue;
        };
        let hosts = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT b.id, b.hostname FROM agents a JOIN agents b ON b.tenant_id = a.tenant_id AND {same} \
               AND b.id <> a.id AND b.status = 'active' \
             WHERE a.id = $1 AND ($2::uuid[] IS NULL OR b.id = ANY($2)) ORDER BY lower(b.hostname), b.id LIMIT 50"
        )))
        .bind(id)
        .bind(allowed)
        .fetch_all(pool)
        .await?;
        shared.push(Shared {
            kind: kind.into(),
            value: text,
            accepted,
            hosts,
            total,
        });
    }
    let history = sqlx::query_as(
        "SELECT observed_at, field, old_value, new_value FROM agent_identity_history \
         WHERE agent_id = $1 ORDER BY observed_at DESC, id DESC LIMIT 100",
    )
    .bind(id)
    .fetch_all(pool)
    .await?;
    Ok(IdentityReport {
        head,
        certificate,
        boot_id,
        copies,
        shared,
        history,
    })
}

/// Somebody looked at the warnings of a host: what it shares is fine, on all
/// hosts that share it, and its copies are dealt with. A copy that tries again
/// and a new host with the same value are shown again. Returns what was
/// accepted.
pub async fn review(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> DbResult<Vec<String>> {
    sqlx::query("UPDATE agents SET identity_reviewed_at = now() WHERE id = $1")
        .bind(id)
        .execute(&mut **tx)
        .await?;
    let mut accepted = Vec::new();
    for (kind, value, same) in SHARED {
        let key: Option<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT '{kind}:' || {value} FROM agents a WHERE a.id = $1 AND a.status = 'active' \
             AND {value} IS NOT NULL AND EXISTS (SELECT 1 FROM agents b \
               WHERE b.tenant_id = a.tenant_id AND {same} AND b.id <> a.id AND b.status = 'active')"
        )))
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
        let Some(key) = key else { continue };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE agents b SET identity_accepted = array_append(b.identity_accepted, $2) FROM agents a \
             WHERE a.id = $1 AND b.tenant_id = a.tenant_id AND {same} AND b.status = 'active' \
               AND NOT $2 = ANY(b.identity_accepted)"
        )))
        .bind(id)
        .bind(&key)
        .execute(&mut **tx)
        .await?;
        accepted.push(key);
    }
    Ok(accepted)
}

/// The refused machine is the right one: it gets the identity, and the one
/// that holds it now is refused from its next request on.
pub async fn adopt(tx: &mut Transaction<'_, Postgres>, id: Uuid, copy: Uuid) -> DbResult<Copy> {
    sqlx::query("SELECT 1 FROM agents WHERE id = $1 AND status = 'active' FOR UPDATE")
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(DbError::NotFound)?;
    let found = rows(tx, id)
        .await?
        .into_iter()
        .any(|r| r.id == copy && r.state == "refused");
    if !found {
        return Err(DbError::NotFound);
    }
    let valid: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT {STILL_VALID} FROM agent_instances n WHERE n.id = $1"
    )))
    .bind(copy)
    .fetch_one(&mut **tx)
    .await?;
    if !valid {
        // It would be refused all the same, and the present one too.
        return Err(DbError::Conflict(
            "the certificate of this machine was replaced; enroll it with a recovery token for this host".into(),
        ));
    }
    retire_current(tx, id, true).await?;
    Ok(sqlx::query_as(
        "UPDATE agent_instances SET state = 'current', confirmed = false, refused_at = NULL WHERE id = $1 \
         RETURNING id, boot_id, machine_id, vm_uuid, hostname, client_ip, state, confirmed, false AS open, false AS adoptable, \
           first_seen_at, last_seen_at",
    )
    .bind(copy)
    .fetch_one(&mut **tx)
    .await?)
}

/// Retention, with the history of packages.
pub async fn purge_older_than(pool: &PgPool, days: i64) -> DbResult<u64> {
    Ok(
        sqlx::query("DELETE FROM agent_identity_history WHERE observed_at < $1")
            .bind(OffsetDateTime::now_utc() - Duration::days(days))
            .execute(pool)
            .await?
            .rows_affected(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: OffsetDateTime = OffsetDateTime::UNIX_EPOCH;

    fn machine(boot: u128, vm: u128, name: &str) -> Instance {
        Instance {
            boot_id: Uuid::from_u128(boot),
            machine_id: "0".repeat(32),
            vm_uuid: (vm > 0).then(|| Uuid::from_u128(vm)),
            hostname: Some(name.into()),
        }
    }

    fn row(i: &Instance, state: &str, refused: Option<i64>, confirmed: bool) -> Row {
        Row {
            id: Uuid::nil(),
            boot_id: i.boot_id,
            machine_id: i.machine_id.clone(),
            vm_uuid: i.vm_uuid,
            hostname: i.hostname.clone(),
            name_key: name_key(i).into(),
            state: state.into(),
            confirmed,
            refused_at: refused.map(|s| NOW - Duration::seconds(s)),
        }
    }

    /// The present holder was last heard of `ago` seconds ago.
    fn ask(rows: &[Row], i: &Instance, ago: i64) -> Decision {
        let seen = Some(NOW - Duration::seconds(ago));
        decide(rows, i, seen, NOW, Duration::seconds(180))
    }

    const WAIT: Decision = Decision::Refuse { confirmed: false };
    const COPY: Decision = Decision::Refuse { confirmed: true };

    #[test]
    fn a_reboot_is_no_copy() {
        let a = machine(1, 10, "web");
        let rows = [row(&a, "current", None, false)];
        assert_eq!(ask(&[], &a, 5), Decision::Take);
        assert_eq!(ask(&rows, &a, 5), Decision::Known);
        assert_eq!(ask(&rows, &machine(2, 10, "web"), 5), Decision::Take);
        // Also without a UUID.
        let bare = machine(1, 0, "web");
        let rows = [row(&bare, "current", None, false)];
        assert_eq!(ask(&rows, &machine(2, 0, "web"), 5), Decision::Take);
    }

    #[test]
    fn a_clone_is_refused_while_the_original_reports() {
        let a = machine(1, 10, "web");
        let rows = [row(&a, "current", None, false)];
        assert_eq!(ask(&rows, &machine(2, 20, "web"), 5), WAIT, "other UUID");
        // Containers of one machine: everything is the same but the name.
        let c = machine(1, 0, "web");
        let rows = [row(&c, "current", None, false)];
        assert_eq!(ask(&rows, &machine(1, 0, "db"), 5), WAIT);
    }

    #[test]
    fn a_rename_or_a_move_goes_on_by_itself() {
        let a = machine(1, 10, "web");
        // Renamed while it runs: the same system.
        let rows = [row(&a, "current", None, false)];
        assert_eq!(ask(&rows, &machine(1, 10, "db"), 5), Decision::Known);
        // Renamed with a reboot: at once.
        assert_eq!(ask(&rows, &machine(2, 10, "db"), 5), Decision::Take);
        // Moved, or renamed without a UUID: refused at first, then the old one
        // was never heard of again.
        let bare = machine(1, 0, "web");
        for (a, b) in [(&a, machine(2, 20, "web")), (&bare, machine(2, 0, "db"))] {
            let rows = [
                row(a, "current", None, false),
                row(&b, "refused", Some(150), false),
            ];
            assert_eq!(ask(&rows, &b, 170), WAIT);
            assert_eq!(ask(&rows, &b, 181), Decision::Take);
        }
    }

    #[test]
    fn a_copy_stays_out_when_the_original_is_off() {
        let (a, b) = (machine(1, 10, "web"), machine(2, 20, "web"));
        // The original reported after the copy had been refused.
        let rows = [
            row(&a, "current", None, false),
            row(&b, "refused", Some(900), false),
        ];
        assert_eq!(ask(&rows, &b, 600), COPY);
        // And after a reboot of the copy.
        let rows = [
            row(&a, "current", None, false),
            row(&b, "refused", Some(900), true),
        ];
        assert_eq!(ask(&rows, &machine(3, 20, "web"), 600), COPY);
        assert_eq!(ask(&rows, &machine(3, 10, "web"), 600), Decision::Take);
    }

    #[test]
    fn the_first_one_is_right_when_two_take_turns() {
        // Nothing tells them apart but the boot id.
        let (a, b) = (machine(1, 0, "web"), machine(2, 0, "web"));
        let rows = [
            row(&a, "former", None, false),
            row(&b, "current", None, false),
        ];
        assert_eq!(ask(&rows, &a, 5), Decision::Return);
        let rows = [
            row(&a, "current", None, false),
            row(&b, "refused", Some(10), true),
        ];
        assert_eq!(ask(&rows, &b, 5), COPY);
        // A clone with the same UUID but its own name stays out after a reboot.
        let (a, b) = (machine(1, 10, "web"), machine(2, 10, "db"));
        let rows = [
            row(&a, "current", None, false),
            row(&b, "refused", Some(10), true),
        ];
        assert_eq!(ask(&rows, &machine(3, 10, "db"), 5), COPY);
        assert_eq!(ask(&rows, &machine(3, 10, "web"), 5), Decision::Take);
    }

    #[test]
    fn a_name_and_back_in_one_boot_is_one_machine() {
        let (web, db) = (machine(1, 0, "web"), machine(1, 0, "db"));
        let rows = [
            row(&web, "former", None, false),
            row(&db, "current", None, false),
        ];
        assert_eq!(ask(&rows, &web, 5), WAIT);
        assert_eq!(ask(&rows, &web, 181), Decision::Take);
        // With a UUID there is nothing to wait for.
        let a = machine(1, 10, "web");
        let mut b = a.clone();
        b.machine_id = "1".repeat(32);
        let rows = [
            row(&a, "former", None, false),
            row(&b, "current", None, false),
        ];
        assert_eq!(ask(&rows, &a, 5), Decision::Take);
    }
}
