//! `GET /api/v1/events`: server-sent events that tell a dashboard what to
//! load again.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderName, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream;
use tokio::sync::broadcast::error::RecvError;
use tokio::time::Instant;

use crate::error::ApiResult;
use crate::live::{Subscription, Topic};
use crate::principal::Principal;
use crate::state::AppState;

/// A stream ends after this time and the browser opens a new one, which
/// checks the session and the permissions again.
const LIFETIME: Duration = Duration::from_secs(300);
/// Below the usual 60-second read timeout of a reverse proxy.
const KEEP_ALIVE: Duration = Duration::from_secs(20);

struct Stream {
    sub: Subscription,
    allowed: BTreeSet<Topic>,
    until: Instant,
    greeted: bool,
}

fn event(name: &str, topics: impl IntoIterator<Item = Topic>) -> Event {
    let names: Vec<&str> = topics.into_iter().map(Topic::name).collect();
    Event::default().event(name).data(names.join(","))
}

async fn next(mut s: Stream) -> Option<(Result<Event, Infallible>, Stream)> {
    if !s.greeted {
        s.greeted = true;
        let e = event("ready", s.allowed.iter().copied());
        return Some((Ok(e), s));
    }
    loop {
        let changed = tokio::select! {
            r = s.sub.changes.recv() => match r {
                Ok(topics) => topics.intersection(&s.allowed).copied().collect(),
                // This reader was too slow: say that anything may have changed.
                Err(RecvError::Lagged(_)) => s.allowed.clone(),
                Err(RecvError::Closed) => return None,
            },
            _ = s.sub.stopping.wait_for(|v| *v) => return None,
            () = tokio::time::sleep_until(s.until) => return None,
        };
        if !changed.is_empty() {
            let e = event("change", changed);
            return Some((Ok(e), s));
        }
    }
}

/// Live updates as server-sent events.
///
/// `ready` is sent first, then `change` when something changed. The data is
/// a comma-separated list of topics (`hosts`, `vulnerabilities`,
/// `patch_jobs`, `alerts`, `intel`, `integrations`), limited to what the
/// caller may read; load the data with the other endpoints. A stream ends
/// after five minutes. 204 means that live updates are not available now.
#[utoipa::path(get, path = "/api/v1/events", tag = "live",
    responses((status = 200, content_type = "text/event-stream", body = String), (status = 204)))]
pub async fn stream(State(state): State<AppState>, principal: Principal) -> ApiResult<Response> {
    let allowed: BTreeSet<Topic> = Topic::ALL
        .into_iter()
        .filter(|t| principal.permissions.contains(t.permission()))
        .collect();
    if allowed.is_empty() {
        principal.permissions.require(Topic::Hosts.permission())?;
    }
    let Some(sub) = state.live.subscribe() else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };
    let events = stream::unfold(
        Stream {
            sub,
            allowed,
            until: Instant::now() + LIFETIME,
            greeted: false,
        },
        next,
    );
    Ok((
        // nginx would otherwise hold events back.
        [(HeaderName::from_static("x-accel-buffering"), "no")],
        Sse::new(events).keep_alive(KeepAlive::new().interval(KEEP_ALIVE)),
    )
        .into_response())
}
