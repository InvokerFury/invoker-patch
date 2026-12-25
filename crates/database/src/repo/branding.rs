//! The organization's own name and logo.

use crate::DbResult;

#[derive(Clone, Debug, Default, sqlx::FromRow)]
pub struct Branding {
    pub organization: Option<String>,
    pub logo_png: Option<Vec<u8>>,
}

pub async fn get<'e>(ex: impl sqlx::PgExecutor<'e>) -> DbResult<Branding> {
    let found = sqlx::query_as("SELECT organization, logo_png FROM branding")
        .fetch_optional(ex)
        .await?;
    Ok(found.unwrap_or_default())
}

pub async fn set<'e>(ex: impl sqlx::PgExecutor<'e>, b: &Branding) -> DbResult<()> {
    sqlx::query(
        "INSERT INTO branding (organization, logo_png) VALUES ($1, $2) \
         ON CONFLICT (id) DO UPDATE SET organization = EXCLUDED.organization, \
           logo_png = EXCLUDED.logo_png, updated_at = now()",
    )
    .bind(&b.organization)
    .bind(&b.logo_png)
    .execute(ex)
    .await?;
    Ok(())
}
