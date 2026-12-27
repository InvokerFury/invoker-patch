//! Password hashing away from the async threads. One hash takes 19 MiB and some
//! ten milliseconds of a core, so only a few run at a time and the others
//! wait: a flood of logins cannot use up the memory of the server.

use invoker_auth::password;

use crate::error::{ApiError, ApiResult};
use crate::state::AppState;

async fn run<T: Send + 'static>(
    state: &AppState,
    f: impl FnOnce() -> T + Send + 'static,
) -> ApiResult<T> {
    let slot = state
        .hash_slots
        .clone()
        .acquire_owned()
        .await
        .map_err(|e| ApiError::Internal(e.into()))?;
    tokio::task::spawn_blocking(move || {
        // Held by the work and not by the request, which may be cancelled.
        let _slot = slot;
        f()
    })
    .await
    .map_err(|e| ApiError::Internal(e.into()))
}

pub async fn hash(state: &AppState, pw: String) -> ApiResult<String> {
    run(state, move || password::hash(&pw))
        .await?
        .map_err(|e| ApiError::Internal(e.into()))
}

/// Without a stored hash this takes the same time and is never right.
pub async fn verify(state: &AppState, pw: String, stored: Option<String>) -> ApiResult<bool> {
    run(state, move || match stored {
        Some(phc) => password::verify(&pw, &phc),
        None => {
            password::verify_dummy(&pw);
            false
        }
    })
    .await
}
