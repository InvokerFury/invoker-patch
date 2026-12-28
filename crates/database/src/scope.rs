//! Whose data a connection may touch.
//!
//! A web request runs inside [`request`]. Until it is known who sent it, its
//! connections see no customer's data; [`enter`] then limits them to one
//! customer. The pool applies this each time a connection is taken, so a
//! query that forgets the customer finds nothing of the others.
//!
//! Outside a request it depends on the pool: the worker and the tools work
//! for the whole platform, while the API sees nothing unless the code says
//! [`platform`].
//!
//! PostgreSQL enforces it: the connection switches to the role
//! `invoker_tenant`, for which row level security counts.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use invoker_egress::Reach;
use sqlx::postgres::PgPoolOptions;
use sqlx::{AssertSqlSafe, PgConnection, PgPool};
use uuid::Uuid;

/// The customer that owns everything created before there were several.
pub const DEFAULT_TENANT: Uuid = Uuid::from_u128(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    Nobody,
    Tenant(Uuid),
    Platform,
}

const TENANT_ROLE: &str = "invoker_tenant";

tokio::task_local! {
    static SCOPE: Arc<Mutex<Scope>>;
    /// Set while a host reports, see [`host`].
    static HOST: ();
}

/// Run a web request: no customer's data until [`enter`].
pub async fn request<F: Future>(f: F) -> F::Output {
    SCOPE.scope(Arc::new(Mutex::new(Scope::Nobody)), f).await
}

/// Like [`request`], for a report of a host. All hosts send the same few
/// queries again and again, so PostgreSQL may keep one plan for each.
pub async fn host<F: Future>(f: F) -> F::Output {
    HOST.scope((), request(f)).await
}

/// How PostgreSQL plans a query that it already knows. People set different
/// filters each time. After five calls it would switch to one plan for all
/// values, which cannot use the index of the filter that is set and takes many
/// times as long.
fn plan_mode() -> &'static str {
    match HOST.try_with(|()| ()) {
        Ok(()) => "auto",
        Err(_) => "force_custom_plan",
    }
}

/// Limit the rest of the request to one customer. Does nothing outside of
/// [`request`].
pub fn enter(tenant: Uuid) {
    let _ = SCOPE.try_with(|s| {
        *s.lock().unwrap_or_else(PoisonError::into_inner) = Scope::Tenant(tenant);
    });
}

/// Run a part of a request for the whole platform: finding out who sent it,
/// and what belongs to no customer.
pub async fn platform<F: Future>(f: F) -> F::Output {
    SCOPE.scope(Arc::new(Mutex::new(Scope::Platform)), f).await
}

/// Run something for one customer outside of a request.
pub async fn tenant<F: Future>(tenant: Uuid, f: F) -> F::Output {
    SCOPE
        .scope(Arc::new(Mutex::new(Scope::Tenant(tenant))), f)
        .await
}

/// Where the server may connect to for something that this customer entered.
/// Only the operator may name addresses of the operator's own network.
pub fn reach(tenant: Uuid, private_destinations: bool) -> Reach {
    if tenant == DEFAULT_TENANT || private_destinations {
        Reach::Anywhere
    } else {
        Reach::Public
    }
}

fn current() -> Option<Scope> {
    SCOPE
        .try_with(|s| *s.lock().unwrap_or_else(PoisonError::into_inner))
        .ok()
}

/// Rather nothing than the data of every customer.
fn not_enforced() -> sqlx::Error {
    sqlx::Error::Configuration(crate::DbError::TenantRole.to_string().into())
}

/// Limit one transaction to a customer, whatever the scope around it. Used
/// where the customer becomes known halfway.
pub async fn within(tx: &mut PgConnection, tenant: Uuid) -> sqlx::Result<()> {
    let role = if is_enforced(tx).await? {
        TENANT_ROLE
    } else if tenant == DEFAULT_TENANT {
        "none"
    } else {
        return Err(not_enforced());
    };
    sqlx::query("SELECT set_config('invoker.tenant', $1, true), set_config('role', $2, true)")
        .bind(tenant.to_string())
        .bind(role)
        .execute(tx)
        .await?;
    Ok(())
}

/// What a pool knows about its database.
struct Pool {
    /// Used outside of a request.
    outside: Scope,
    /// The role exists and may be used.
    ready: AtomicBool,
    /// Some connection was limited, so others must be reset.
    used: AtomicBool,
}

/// The connected user may switch to the role. Before PostgreSQL 16, being a
/// member was enough for that.
const MAY_SWITCH: &str = "COALESCE((SELECT pg_has_role(session_user, oid, \
      CASE WHEN current_setting('server_version_num')::int >= 160000 THEN 'SET' ELSE 'MEMBER' END) \
    FROM pg_roles WHERE rolname = 'invoker_tenant'), FALSE)";

/// Whether requests can be limited in this database. Without the role there
/// must not be more than one customer.
pub async fn is_enforced(conn: &mut PgConnection) -> sqlx::Result<bool> {
    // One table stands for all: they are granted together.
    let sql = format!(
        "SELECT CASE WHEN {MAY_SWITCH} AND to_regclass('tenants') IS NOT NULL \
         THEN has_table_privilege('invoker_tenant', to_regclass('tenants'), 'SELECT') ELSE FALSE END"
    );
    sqlx::query_scalar(AssertSqlSafe(sql)).fetch_one(conn).await
}

/// Give the role its rights on the tables, if it exists.
pub(crate) async fn prepare(conn: &mut PgConnection) -> sqlx::Result<()> {
    let sql = format!("SELECT {MAY_SWITCH}");
    let usable: bool = sqlx::query_scalar(AssertSqlSafe(sql))
        .fetch_one(&mut *conn)
        .await?;
    if usable && !is_enforced(conn).await? {
        sqlx::query("SELECT invoker_grant_tenant_role()")
            .execute(conn)
            .await?;
    }
    Ok(())
}

async fn apply(pool: &Pool, conn: &mut PgConnection) -> sqlx::Result<()> {
    let (role, tenant) = match current().unwrap_or(pool.outside) {
        Scope::Platform if !pool.used.load(Ordering::Acquire) => return Ok(()),
        Scope::Platform => ("none", String::new()),
        Scope::Nobody => (TENANT_ROLE, String::new()),
        Scope::Tenant(id) => (TENANT_ROLE, id.to_string()),
    };
    if role != "none" && !pool.ready.load(Ordering::Acquire) {
        if !is_enforced(conn).await? {
            sqlx::query("SELECT set_config('plan_cache_mode', $1, false)")
                .bind(plan_mode())
                .execute(conn)
                .await?;
            // One customer, whose data this is.
            return match tenant.as_str() {
                "" => Ok(()),
                t if t == DEFAULT_TENANT.to_string() => Ok(()),
                _ => Err(not_enforced()),
            };
        }
        pool.ready.store(true, Ordering::Release);
    }
    if role != "none" {
        pool.used.store(true, Ordering::Release);
    }
    sqlx::query(
        "SELECT set_config('invoker.tenant', $1, false), set_config('role', $2, false), \
           set_config('plan_cache_mode', $3, false)",
    )
    .bind(tenant)
    .bind(role)
    .bind(plan_mode())
    .execute(conn)
    .await?;
    Ok(())
}

/// Code outside of a request works for the whole platform.
pub fn open(options: PgPoolOptions) -> PgPoolOptions {
    limited(options, Scope::Platform)
}

/// Code outside of a request sees no customer's data.
pub fn closed(options: PgPoolOptions) -> PgPoolOptions {
    limited(options, Scope::Nobody)
}

fn limited(options: PgPoolOptions, outside: Scope) -> PgPoolOptions {
    let pool = Arc::new(Pool {
        outside,
        ready: AtomicBool::new(false),
        used: AtomicBool::new(false),
    });
    let again = pool.clone();
    options
        .after_connect(move |conn, _| {
            let pool = pool.clone();
            Box::pin(async move {
                // For every connection, also where nothing else is set: in the
                // worker, and in a database without the role. The planner
                // overrates our larger queries, and compiling one for that
                // takes seconds.
                sqlx::query(
                    "SELECT set_config('jit', 'off', false), \
                       set_config('plan_cache_mode', 'force_custom_plan', false)",
                )
                .execute(&mut *conn)
                .await?;
                apply(&pool, conn).await
            })
        })
        .before_acquire(move |conn, _| {
            let pool = again.clone();
            Box::pin(async move { apply(&pool, conn).await.map(|()| true) })
        })
}

/// A [`closed`] pool to the same database, for tests that are given a plain one.
pub fn closed_copy(pool: &PgPool) -> PgPool {
    copy(closed(PgPoolOptions::new()), pool)
}

/// The same with an [`open`] pool.
pub fn open_copy(pool: &PgPool) -> PgPool {
    copy(open(PgPoolOptions::new()), pool)
}

fn copy(options: PgPoolOptions, pool: &PgPool) -> PgPool {
    options
        .max_connections(5)
        .connect_lazy_with((*pool.connect_options()).clone())
}
