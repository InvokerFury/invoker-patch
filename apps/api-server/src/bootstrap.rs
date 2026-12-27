//! First-run administrator creation (CLI only; there is no unauthenticated
//! setup endpoint that an attacker could race).

use anyhow::{Context, bail};
use invoker_audit::{Actor, AuditEvent};
use invoker_auth::PasswordPolicy;
use invoker_config::AppConfig;
use invoker_database::repo::{roles, tenants, users};
use invoker_database::scope;
use sqlx::PgPool;
use uuid::Uuid;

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
    tx.commit().await?;
    Ok(n)
}
