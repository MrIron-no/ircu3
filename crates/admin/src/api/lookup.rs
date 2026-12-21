//! The user and channel lookups of the diagnostics page, passed on to the hub's `/lookup/*` endpoints.
//!
//! | Path | |
//! | --- | --- |
//! | `GET /api/lookup/users?q=&limit=&cursor=` | users matching a nick or `nick!user@host` mask, a page at a time |
//! | `GET /api/lookup/channels?q=&limit=&cursor=` | channels matching a name mask |
//! | `GET /api/lookup/channel?name=&limit=&cursor=` | one channel and a page of its members |
//!
//! Every role may look up; a viewer gets no real host and no IP address: the hub is asked to match masks against
//! the shown host only, and `real_host` and `ip` are dropped from the answer. Each session may make
//! [`LOOKUP_RATE`] lookups a second (a burst of as many), so a page left typing cannot load the hub.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::Value;

use super::{App, error};
use crate::session::{Role, Session};

/// Lookups a session may make per second, and the burst it may make at once.
pub const LOOKUP_RATE: f64 = 5.0;
/// A session's bucket is forgotten after this long without a lookup.
const IDLE: Duration = Duration::from_secs(60);

pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/api/lookup/users", get(users))
        .route("/api/lookup/channels", get(channels))
        .route("/api/lookup/channel", get(channel))
}

/// A token bucket per session (by its CSRF token, which is unique to it).
#[derive(Default)]
pub(super) struct LookupLimiter {
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

impl LookupLimiter {
    /// Takes one token of `key`'s bucket; `false` when it is empty.
    pub(super) fn take(&self, key: &str) -> bool {
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, (_, seen)| now.duration_since(*seen) < IDLE);
        let (tokens, seen) = map.entry(key.to_string()).or_insert((LOOKUP_RATE, now));
        *tokens =
            (*tokens + now.duration_since(*seen).as_secs_f64() * LOOKUP_RATE).min(LOOKUP_RATE);
        *seen = now;
        if *tokens >= 1.0 {
            *tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    q: Option<String>,
    name: Option<String>,
    limit: Option<String>,
    cursor: Option<String>,
}

impl Params {
    /// The parameters to pass on: those given, by name.
    fn pairs(self) -> Vec<(&'static str, String)> {
        [
            ("q", self.q),
            ("name", self.name),
            ("limit", self.limit),
            ("cursor", self.cursor),
        ]
        .into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect()
    }
}

/// Passes the lookup on to the hub's `path` and answers with the hub's status and JSON; `strip` edits a good answer.
async fn forward(
    app: &App,
    session: &Session,
    path: &str,
    query: Vec<(&'static str, String)>,
    strip: impl FnOnce(&mut Value),
) -> Response {
    if !app.inner.lookups.take(&session.csrf) {
        return error(StatusCode::TOO_MANY_REQUESTS, "too many lookups; slow down");
    }
    match app.inner.hub.lookup(path, &query).await {
        Ok((status, mut body)) => {
            if status.is_success() {
                strip(&mut body);
            }
            let status = StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            (status, Json(body)).into_response()
        }
        Err(e) => error(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

/// What only admins see of a user: the real host and the IP address.
const ADMIN_ONLY: [&str; 2] = ["real_host", "ip"];

async fn users(
    State(app): State<App>,
    Extension(s): Extension<Session>,
    params: Result<Query<Params>, QueryRejection>,
) -> Response {
    let p = match params {
        Ok(Query(p)) => p,
        Err(e) => return error(StatusCode::BAD_REQUEST, e.body_text()),
    };
    let admin = s.role == Role::Admin;
    let mut query = p.pairs();
    query.push(("real", admin.to_string()));
    forward(&app, &s, "/lookup/users", query, |body| {
        if admin {
            return;
        }
        if let Some(users) = body.get_mut("users").and_then(Value::as_array_mut) {
            for u in users.iter_mut().filter_map(Value::as_object_mut) {
                for k in ADMIN_ONLY {
                    u.remove(k);
                }
            }
        }
    })
    .await
}

async fn channels(
    State(app): State<App>,
    Extension(s): Extension<Session>,
    params: Result<Query<Params>, QueryRejection>,
) -> Response {
    let p = match params {
        Ok(Query(p)) => p,
        Err(e) => return error(StatusCode::BAD_REQUEST, e.body_text()),
    };
    forward(&app, &s, "/lookup/channels", p.pairs(), |_| {}).await
}

async fn channel(
    State(app): State<App>,
    Extension(s): Extension<Session>,
    params: Result<Query<Params>, QueryRejection>,
) -> Response {
    let p = match params {
        Ok(Query(p)) => p,
        Err(e) => return error(StatusCode::BAD_REQUEST, e.body_text()),
    };
    forward(&app, &s, "/lookup/channel", p.pairs(), |_| {}).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bucket_holds_a_burst_and_refills_per_session() {
        let l = LookupLimiter::default();
        for _ in 0..5 {
            assert!(l.take("a"));
        }
        assert!(!l.take("a"));
        assert!(l.take("b"), "per session");
        std::thread::sleep(Duration::from_millis(250));
        assert!(l.take("a"), "refilled");
        assert!(!l.take("a"));
    }
}
