//! First-run administrator creation (CLI only; there is no unauthenticated
//! setup endpoint that an attacker could race).

use std::path::Path;

use anyhow::{Context, bail};
use invoker_audit::{Actor, AuditEvent};
use invoker_auth::PasswordPolicy;
use invoker_config::{AppConfig, SecretsConfig};
use invoker_database::repo::{roles, server_keys, tenants, users};
use invoker_database::scope;
use invoker_pki::AgentCa;
use invoker_secrets::SecretBox;
use invoker_secrets::source::{self, KeySource};
use sqlx::PgPool;
use uuid::Uuid;

const OTHER_KEYS: &str = "Copy the files from the other API server or from the backup (docs/operations/disaster-recovery.md). \
     If they are lost for good, see `invoker-api accept-new-keys --help`";

/// The master key, which must be the one that this database was used with.
pub async fn load_secrets(
    pool: &PgPool,
    cfg: &SecretsConfig,
) -> anyhow::Result<(SecretBox, KeySource)> {
    let known = scope::platform(server_keys::recorded(pool, server_keys::SECRETS)).await?;
    if known.is_some() && source::would_create(cfg) {
        bail!(
            "the secrets master key {} is missing, and this database was used with one. {OTHER_KEYS}",
            cfg.key_file.display()
        );
    }
    let (secrets, from) = source::load(cfg)
        .await
        .context("loading the secrets master key")?;
    if known.is_some() && secrets.key_id().is_none() {
        bail!(
            "no secrets master key is configured, and this database was used with one. {OTHER_KEYS}"
        );
    }
    if let Some(id) = secrets.key_id() {
        let has = |k: &str| secrets.has_key(k);
        if !scope::platform(server_keys::agree(pool, server_keys::SECRETS, id, has)).await? {
            bail!("the secrets master key ({from}) is not the one of this database. {OTHER_KEYS}");
        }
    }
    Ok((secrets, from))
}

/// The CA of the hosts, which must be the one that they enrolled with.
pub async fn load_agent_ca(pool: &PgPool, dir: &Path) -> anyhow::Result<AgentCa> {
    let known = scope::platform(server_keys::recorded(pool, server_keys::AGENT_CA)).await?;
    if known.is_some() && !AgentCa::exists(dir) {
        bail!(
            "the keys of the agent CA in {} are missing, and hosts use them. {OTHER_KEYS}",
            dir.display()
        );
    }
    let ca = AgentCa::load_or_create(dir).context("loading agent CA")?;
    let id = ca.identity();
    if !scope::platform(server_keys::agree(pool, server_keys::AGENT_CA, &id, |_| {
        false
    }))
    .await?
    {
        bail!(
            "the agent CA in {} is not the one of this database. {OTHER_KEYS}",
            dir.display()
        );
    }
    Ok(ca)
}

/// Another administrator for a customer that has none who can sign in.
pub async fn create_admin_of(
    pool: &PgPool,
    cfg: &AppConfig,
    customer: &str,
    username: &str,
    email: Option<&str>,
    password: &str,
) -> anyhow::Result<Uuid> {
    let id = tenants::find_by_name(pool, customer)
        .await
        .with_context(|| format!("no customer named {customer}"))?;
    scope::tenant(id, create_admin(pool, cfg, username, email, password)).await
}

pub async fn create_admin(
    pool: &PgPool,
    cfg: &AppConfig,
    username: &str,
    email: Option<&str>,
    password: &str,
) -> anyhow::Result<Uuid> {
    if let Err(v) = PasswordPolicy::new(cfg.auth.password_min_length).check(password, username) {
        bail!("password rejected: {v}");
    }
    let pw = password.to_owned();
    let hash = tokio::task::spawn_blocking(move || invoker_auth::password::hash(&pw)).await??;
    let admin_role = roles::get_by_name(pool, "administrator")
        .await
        .context("administrator role missing")?;
    let mut tx = pool.begin().await?;
    let user = users::create(
        &mut tx,
        &users::NewUser {
            username,
            email,
            display_name: None,
            password_hash: &hash,
            must_change_password: false,
        },
    )
    .await?;
    users::set_roles(&mut tx, user.id, &[admin_role.id], None).await?;
    invoker_audit::record(
        &mut *tx,
        &Actor::system(),
        &AuditEvent::new("users.bootstrap_admin").target("user", user.id),
    )
    .await?;
    tx.commit().await?;
    Ok(user.id)
}

/// Turn two-factor login off for a user who lost the app and the recovery
/// codes, when no other administrator can do it in the dashboard.
pub async fn reset_two_factor(pool: &PgPool, username: &str) -> anyhow::Result<()> {
    use invoker_database::repo::{sessions, two_factor};
    let (user, _) = users::find_for_login(pool, username)
        .await?
        .with_context(|| format!("no user named {username}"))?;
    let mut tx = pool.begin().await?;
    if !two_factor::remove(&mut tx, user.id).await? {
        bail!("two-factor login is not on for {username}");
    }
    sessions::revoke_all_for_user(&mut *tx, user.id, None).await?;
    invoker_audit::record(
        &mut *tx,
        &Actor::system(),
        &AuditEvent::new("users.two_factor_reset").target("user", user.id),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Re-encrypt every stored credential that is not sealed with the current
/// key. Fails without changing anything else if a credential cannot be
/// opened (its key is missing from `previous_keys`).
pub async fn rotate_secrets(
    pool: &sqlx::PgPool,
    secrets: &invoker_secrets::SecretBox,
    key_id: &str,
) -> anyhow::Result<usize> {
    use invoker_database::repo::{ai, channels, integrations, network_devices, proxy, two_factor};
    let stale = channels::sealed_with_other_key(pool, key_id).await?;
    let mut tx = pool.begin().await?;
    let mut n = 0;
    for (id, sealed) in stale {
        let ctx = format!("channel:{id}");
        let plain = secrets
            .open(&ctx, &sealed)
            .map_err(|e| anyhow::anyhow!("channel {id}: {e}"))?;
        let resealed = secrets
            .seal(&ctx, &plain)
            .map_err(|e| anyhow::anyhow!("channel {id}: {e}"))?;
        if channels::replace_sealed(&mut *tx, id, &sealed, &resealed).await? {
            n += 1;
        }
    }
    for (id, sealed) in integrations::sealed_with_other_key(pool, key_id).await? {
        let ctx = format!("integration:{id}");
        let plain = secrets
            .open(&ctx, &sealed)
            .map_err(|e| anyhow::anyhow!("integration {id}: {e}"))?;
        let resealed = secrets
            .seal(&ctx, &plain)
            .map_err(|e| anyhow::anyhow!("integration {id}: {e}"))?;
        if integrations::replace_sealed(&mut *tx, id, &sealed, &resealed).await? {
            n += 1;
        }
    }
    for (id, sealed) in two_factor::sealed_with_other_key(pool, key_id).await? {
        let ctx = crate::routes::two_factor::seal_context(id);
        let plain = secrets
            .open(&ctx, &sealed)
            .map_err(|e| anyhow::anyhow!("two-factor login of user {id}: {e}"))?;
        let resealed = secrets
            .seal(&ctx, &plain)
            .map_err(|e| anyhow::anyhow!("two-factor login of user {id}: {e}"))?;
        if two_factor::replace_sealed(&mut *tx, id, &sealed, &resealed).await? {
            n += 1;
        }
    }
    for (id, sealed) in ai::sealed_with_other_key(pool, key_id).await? {
        let ctx = invoker_ai::provider::key_context(id);
        let plain = secrets
            .open(&ctx, &sealed)
            .map_err(|e| anyhow::anyhow!("AI provider {id}: {e}"))?;
        let resealed = secrets
            .seal(&ctx, &plain)
            .map_err(|e| anyhow::anyhow!("AI provider {id}: {e}"))?;
        if ai::replace_sealed(&mut *tx, id, &sealed, &resealed).await? {
            n += 1;
        }
    }
    for (id, sealed) in network_devices::sealed_with_other_key(pool, key_id).await? {
        let ctx = invoker_snmp::secret_context(id);
        let plain = secrets
            .open(&ctx, &sealed)
            .map_err(|e| anyhow::anyhow!("network device {id}: {e}"))?;
        let resealed = secrets
            .seal(&ctx, &plain)
            .map_err(|e| anyhow::anyhow!("network device {id}: {e}"))?;
        if network_devices::replace_sealed(&mut *tx, id, &sealed, &resealed).await? {
            n += 1;
        }
    }
    let sealed = proxy::lock(&mut *tx).await?.and_then(|p| p.password);
    if let Some(sealed) = sealed.filter(|s| secrets.needs_rotation(s)) {
        let resealed = secrets
            .open(proxy::SEAL_CONTEXT, &sealed)
            .and_then(|plain| secrets.seal(proxy::SEAL_CONTEXT, &plain))
            .map_err(|e| anyhow::anyhow!("password of the outbound proxy: {e}"))?;
        if proxy::replace_sealed(&mut *tx, &sealed, &resealed).await? {
            n += 1;
        }
    }
    server_keys::replace(&mut tx, server_keys::SECRETS, key_id).await?;
    tx.commit().await?;
    Ok(n)
}

/// The key of this kind was lost: the next start of the API records the one
/// that it has.
pub async fn accept_new_key(pool: &PgPool, kind: &str) -> anyhow::Result<()> {
    let mut tx = pool.begin().await?;
    let lost = server_keys::forget(&mut tx, kind).await?;
    invoker_audit::record(
        &mut *tx,
        &Actor::system(),
        &AuditEvent::new("server.key_accepted")
            .details(serde_json::json!({ "key": kind, "lost": lost })),
    )
    .await?;
    tx.commit().await?;
    Ok(())
}
