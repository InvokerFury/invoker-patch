//! First-run administrator creation (CLI only; there is no unauthenticated
//! setup endpoint that an attacker could race).

use anyhow::{Context, bail};
use invoker_audit::{Actor, AuditEvent};
use invoker_auth::PasswordPolicy;
use invoker_config::AppConfig;
use invoker_database::repo::{roles, users};
use sqlx::PgPool;
use uuid::Uuid;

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
