//! The network config editor's routes: drafts, review, sign and apply, and the config history.
//!
//! | Path | |
//! | --- | --- |
//! | `GET /api/network/editor` | the running config, the user's draft (document, per-section TOML, change status, undo list, problems) and whether apply is possible |
//! | `POST /api/network/draft/start` | `{discard?, from?}`: a new draft from the running head (with `from`, an entry id: that version's config) |
//! | `POST /api/network/draft/edit` | `{edit, check?}`: one [`netedit::Edit`]; with `check`, only what it would do |
//! | `POST /api/network/draft/undo`, `.../discard` | undo the latest change; drop the draft |
//! | `POST /api/network/draft/paste` | `{text, replace, merge}`: what the pasted tables do (`merge: false`) or merge them |
//! | `POST /api/network/draft/rebase` | the draft's changes re-applied onto the running head |
//! | `GET /api/network/review` | the field-by-field diff from the base, its warnings, the problems, the version and digest to sign |
//! | `POST /api/network/apply` | `{digest, confirm_danger}`: sign with the network admin key, post with `If-Match`, read the outcome |
//! | `GET /api/network/chain` | the chain's entries, newest first |
//! | `GET /api/network/chain/diff?from=&to=` | the diff between two entries' configs |
//! | `GET /api/network/chain/{id}/toml` | one entry's config as `network.toml` |
//!
//! Everything that changes a draft, signs or applies needs the admin role on a writable ircu3-admin and is audited.

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use ircu3_core::netconfig::{self, EntryId, NetConfig};
use ircu3_core::privs::Priv;
use ircu3_host::{netadmin, netdiff};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{App, error};
use crate::audit;
use crate::draft::Draft;
use crate::hub::RunningConfig;
use crate::netedit::{self, Outcome};
use crate::serve::ClientAddr;
use crate::session::{Role, Session};
use crate::unix_ms;

/// How long an apply waits for the hub's head to reach the posted version.
pub const OUTCOME_WAIT: Duration = Duration::from_secs(5);
/// How long an apply waits for the members' beacons to show they applied it.
pub const CONFIRM_WAIT: Duration = Duration::from_secs(3);
const POLL: Duration = Duration::from_millis(200);

/// The routes, to merge into the app's `/api` router.
pub(super) fn routes() -> Router<App> {
    Router::new()
        .route("/api/network/editor", get(editor))
        .route("/api/network/draft/start", post(start))
        .route("/api/network/draft/edit", post(edit))
        .route("/api/network/draft/undo", post(undo))
        .route("/api/network/draft/discard", post(discard))
        .route("/api/network/draft/paste", post(paste))
        .route("/api/network/draft/rebase", post(rebase))
        .route("/api/network/review", get(review))
        .route("/api/network/apply", post(apply))
        .route("/api/network/chain", get(chain))
        .route("/api/network/chain/diff", get(chain_diff))
        .route("/api/network/chain/{id}/toml", get(chain_toml))
}

type Addr = Option<Extension<ClientAddr>>;

fn can_edit(app: &App, s: &Session) -> bool {
    edit_refusal(app, s).is_none()
}

/// Why `s` may not edit the network config here, if it may not: only an admin of a writable ircu3-admin that holds
/// a readable network admin key edits. Without the key ircu3-admin shows the mesh, the config and its history, and
/// changes nothing.
pub(crate) fn edit_refusal(app: &App, s: &Session) -> Option<&'static str> {
    if s.role != Role::Admin {
        Some("admins only")
    } else if app.inner.cfg.read_only {
        Some("this ircu3-admin is read-only (read_only = true)")
    } else {
        match &app.inner.cfg.network_admin_key {
            None => Some(
                "no network admin key: this ircu3-admin is read-only (set network_admin_key in admin.toml)",
            ),
            Some(path) if netadmin::read_secret(path).is_err() => {
                Some("the network admin key cannot be read: this ircu3-admin is read-only")
            }
            Some(_) => None,
        }
    }
}

fn require_edit(app: &App, s: &Session) -> Result<(), Response> {
    match edit_refusal(app, s) {
        Some(why) => Err(error(StatusCode::FORBIDDEN, why)),
        None => Ok(()),
    }
}

/// One config record in the audit log.
struct Record<'a> {
    action: &'a str,
    result: &'a str,
    detail: Option<String>,
    base_head: Option<&'a str>,
    new_head: Option<&'a str>,
}

fn audit_config(app: &App, s: &Session, addr: &Addr, r: Record<'_>) {
    app.inner.audit.record(&audit::Entry {
        unix_ms: unix_ms(),
        user: s.user.clone(),
        action: r.action.to_string(),
        result: r.result.to_string(),
        address: addr
            .as_ref()
            .map(|Extension(ClientAddr(a))| a.ip().to_string()),
        detail: r.detail,
        base_head: r.base_head.map(str::to_string),
        new_head: r.new_head.map(str::to_string),
    });
}

fn parse_body<T: serde::de::DeserializeOwned>(body: &[u8], expected: &str) -> Result<T, Response> {
    serde_json::from_slice(body)
        .map_err(|e| error(StatusCode::BAD_REQUEST, format!("expected {expected}: {e}")))
}

async fn running(app: &App) -> Result<Option<RunningConfig>, Response> {
    app.inner
        .hub
        .network_config()
        .await
        .map_err(|e| error(StatusCode::BAD_GATEWAY, format!("{e:#}")))
}

// ---------------------------------------------------------------------------------------------------------------
// The network admin key

/// The key file's state against the running config.
fn key_status(app: &App, running: Option<&NetConfig>) -> Value {
    let Some(path) = &app.inner.cfg.network_admin_key else {
        return json!({ "configured": false });
    };
    match netadmin::read_secret(path) {
        Ok(secret) => {
            let public = netconfig::public_key(&secret);
            json!({
                "configured": true,
                "public": hex::encode(public),
                "matches": running.map(|c| c.admin_key == public),
                "running": running.map(|c| hex::encode(c.admin_key)),
            })
        }
        Err(e) => json!({ "configured": true, "error": format!("{e:#}") }),
    }
}

/// Whether this session may sign and apply now, and if not, why.
fn apply_status(app: &App, s: &Session, running: Option<&NetConfig>) -> Value {
    let key = key_status(app, running);
    let mut reasons: Vec<String> = Vec::new();
    if s.role != Role::Admin {
        reasons.push("your role is viewer: only admins apply configs".into());
    }
    if app.inner.cfg.read_only {
        reasons.push("this ircu3-admin is read-only (read_only = true in admin.toml)".into());
    }
    if key["configured"] == false {
        reasons.push(
            "no network admin key: set network_admin_key in admin.toml to sign configs here".into(),
        );
    } else if let Some(e) = key["error"].as_str() {
        reasons.push(format!("the network admin key cannot be read: {e}"));
    } else if key["matches"] == false {
        reasons.push(format!(
            "the network admin key file's public key {} is not the running config's admin_key {}: this key \
             cannot sign the next config",
            key["public"].as_str().unwrap_or_default(),
            key["running"].as_str().unwrap_or_default()
        ));
    } else if running.is_none() {
        reasons.push("the hub runs no signed config yet".into());
    }
    json!({ "enabled": reasons.is_empty(), "reasons": reasons, "key": key })
}

// ---------------------------------------------------------------------------------------------------------------
// The editor view

fn privileges() -> Vec<String> {
    Priv::ALL
        .into_iter()
        .filter(|p| !p.retired())
        .map(|p| p.name().to_ascii_lowercase())
        .collect()
}

fn doc_view(config: &NetConfig) -> Result<(netedit::Doc, Value), String> {
    let doc = netedit::to_doc(config).map_err(|e| format!("{e:#}"))?;
    let full = netadmin::to_network_toml(config).unwrap_or_else(|e| format!("# {e:#}\n"));
    let view = json!({
        "doc": netedit::doc_json(&doc),
        "toml": netedit::section_texts(&doc),
        "full_toml": full,
        "admin_key": hex::encode(config.admin_key),
    });
    Ok((doc, view))
}

fn draft_view(d: &Draft, running_head: Option<&str>, rules_version: u16) -> Result<Value, String> {
    let (doc, mut view) = doc_view(&d.config)?;
    let base_doc = netedit::to_doc(&d.base).map_err(|e| format!("{e:#}"))?;
    let diff = netdiff::diff(&d.base, &d.config);
    let v = view.as_object_mut().expect("object");
    v.insert("base_head".into(), json!(d.base_head));
    v.insert("base_version".into(), json!(d.base.version));
    v.insert("started_ms".into(), json!(d.started_ms));
    v.insert(
        "stale".into(),
        json!(running_head.is_some_and(|h| h != d.base_head)),
    );
    v.insert("base_doc".into(), netedit::doc_json(&base_doc));
    v.insert("status".into(), netedit::status(&base_doc, &doc));
    v.insert("changes".into(), json!(d.changes()));
    v.insert("change_count".into(), json!(diff.changes.len()));
    v.insert(
        "problems".into(),
        json!(netedit::problems(&d.config, rules_version)),
    );
    Ok(view)
}

async fn editor(State(app): State<App>, Extension(s): Extension<Session>) -> Response {
    match editor_json(&app, &s).await {
        Ok(v) => Json(v).into_response(),
        Err(r) => r,
    }
}

/// The editor's state for session `s` (`GET /api/network/editor`, and the answer of every draft change).
async fn editor_json(app: &App, s: &Session) -> Result<Value, Response> {
    let (running, running_error) = match app.inner.hub.network_config().await {
        Ok(r) => (r, None),
        Err(e) => (None, Some(format!("{e:#}"))),
    };
    let running_view = match &running {
        Some(r) => match doc_view(&r.config) {
            Ok((_, mut v)) => {
                v["head"] = json!(r.head);
                v["version"] = json!(r.version);
                v
            }
            Err(e) => json!({ "head": r.head, "version": r.version, "error": e }),
        },
        None => Value::Null,
    };
    let draft = match app.inner.drafts.get(&s.user) {
        Some(d) => draft_view(
            &d,
            running.as_ref().map(|r| r.head.as_str()),
            app.network_rules(),
        )
        .map_err(|e| error(StatusCode::INTERNAL_SERVER_ERROR, e))?,
        None => Value::Null,
    };
    Ok(json!({
        "sections": netedit::SECTIONS,
        "privileges": privileges(),
        "running": running_view,
        "running_error": running_error,
        "draft": draft,
        "can_edit": can_edit(app, s),
        "apply": apply_status(app, s, running.as_ref().map(|r| &r.config)),
    }))
}

// ---------------------------------------------------------------------------------------------------------------
// Draft changes

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct StartBody {
    /// Replace a draft that has changes.
    #[serde(default)]
    discard: bool,
    /// A chain entry id: start from that version's config (a revert), based on the running head.
    #[serde(default)]
    from: Option<String>,
}

async fn start(
    State(app): State<App>,
    Extension(s): Extension<Session>,
    addr: Addr,
    body: axum::body::Bytes,
) -> Response {
    if let Err(r) = require_edit(&app, &s) {
        return r;
    }
    let body: StartBody = match parse_body(&body, "{\"discard\": bool, \"from\": id}") {
        Ok(b) => b,
        Err(r) => return r,
    };
    if let Some(d) = app.inner.drafts.get(&s.user)
        && !body.discard
        && d.config != d.base
    {
        return error(
            StatusCode::CONFLICT,
            "you have a draft with changes: discard it first",
        );
    }
    let r = match running(&app).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            return error(
                StatusCode::CONFLICT,
                "the hub runs no signed config yet: sign the network's first config with ircd network sign",
            );
        }
        Err(resp) => return resp,
    };
    let mut draft = Draft::new(&r.head, r.config.clone(), unix_ms());
    let mut detail = None;
    if let Some(id) = &body.from {
        let chain = match app.inner.hub.network_chain().await {
            Ok(c) => c,
            Err(e) => return error(StatusCode::BAD_GATEWAY, format!("{e:#}")),
        };
        let mut old = match netedit::config_at(&chain, id) {
            Ok(c) => c,
            Err(e) => return error(StatusCode::NOT_FOUND, e),
        };
        detail = Some(format!("loaded version {}", old.version));
        // The draft is signed as the running config's successor, by its key (key rotation stays with the CLI).
        old.version = r.config.version;
        old.admin_key = r.config.admin_key;
        let base = draft.base.clone();
        draft.change(
            format!("Loaded version {id:.12}"),
            r.head.clone(),
            base,
            old,
        );
    }
    app.inner.drafts.put(&s.user, draft);
    audit_config(
        &app,
        &s,
        &addr,
        Record {
            action: "draft_start",
            result: "ok",
            detail,
            base_head: Some(&r.head),
            new_head: None,
        },
    );
    editor(State(app), Extension(s)).await
}

fn no_draft() -> Response {
    error(StatusCode::NOT_FOUND, "no draft: start one first")
}

#[derive(Deserialize)]
struct EditBody {
    edit: netedit::Edit,
    /// Only say what the edit would do.
    #[serde(default)]
    check: bool,
}

async fn edit(
    State(app): State<App>,
    Extension(s): Extension<Session>,
    addr: Addr,
    body: axum::body::Bytes,
) -> Response {
    if let Err(r) = require_edit(&app, &s) {
        return r;
    }
    let EditBody { edit, check } = match parse_body(&body, "{\"edit\": {\"op\": ...}, \"check\"?}")
    {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Some(d) = app.inner.drafts.get(&s.user) else {
        return no_draft();
    };
    let result = (|| {
        let (edit, notes) = netedit::normalize_edit(&edit)?;
        let base = netedit::to_doc(&d.base).map_err(|e| format!("{e:#}"))?;
        let doc = netedit::to_doc(&d.config).map_err(|e| format!("{e:#}"))?;
        let (doc, label) = netedit::apply_edit(&base, &doc, &edit)?;
        let config = netedit::from_doc(&doc, d.config.version, d.config.admin_key)?;
        Ok::<_, String>((edit, notes, label, config))
    })();
    let (edit, notes, label, config) = match result {
        Ok(r) => r,
        Err(e) => return error(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    let changed = config != d.config;
    if check {
        // The value as read (list fields as lists), what it changes in the draft and what a signature would refuse.
        return Json(json!({
            "label": label,
            "value": edit.value(),
            "notes": notes,
            "changed": changed,
            "diff": netdiff::diff(&d.config, &config),
            "problems": netedit::problems(&config, app.network_rules()),
        }))
        .into_response();
    }
    if changed {
        app.inner.drafts.with(&s.user, |draft| {
            draft.change(
                label.clone(),
                draft.base_head.clone(),
                draft.base.clone(),
                config,
            );
        });
        audit_config(
            &app,
            &s,
            &addr,
            Record {
                action: "draft_edit",
                result: "ok",
                detail: Some(label.clone()),
                base_head: Some(&d.base_head),
                new_head: None,
            },
        );
    }
    match editor_json(&app, &s).await {
        Ok(mut v) => {
            v["edit"] = json!({ "label": label, "changed": changed });
            Json(v).into_response()
        }
        Err(r) => r,
    }
}

async fn undo(State(app): State<App>, Extension(s): Extension<Session>, addr: Addr) -> Response {
    if let Err(r) = require_edit(&app, &s) {
        return r;
    }
    let Some(done) = app
        .inner
        .drafts
        .with(&s.user, |d| d.undo().map(|l| (l, d.base_head.clone())))
    else {
        return no_draft();
    };
    let Some((label, base)) = done else {
        return error(StatusCode::CONFLICT, "nothing to undo");
    };
    audit_config(
        &app,
        &s,
        &addr,
        Record {
            action: "draft_undo",
            result: "ok",
            detail: Some(label),
            base_head: Some(&base),
            new_head: None,
        },
    );
    editor(State(app), Extension(s)).await
}

async fn discard(State(app): State<App>, Extension(s): Extension<Session>, addr: Addr) -> Response {
    if let Err(r) = require_edit(&app, &s) {
        return r;
    }
    let Some(d) = app.inner.drafts.get(&s.user) else {
        return no_draft();
    };
    app.inner.drafts.discard(&s.user);
    audit_config(
        &app,
        &s,
        &addr,
        Record {
            action: "draft_discard",
            result: "ok",
            detail: None,
            base_head: Some(&d.base_head),
            new_head: None,
        },
    );
    editor(State(app), Extension(s)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasteBody {
    text: String,
    /// A pasted member may replace the member with its id and name.
    #[serde(default)]
    replace: bool,
    /// Merge into the draft; otherwise only say what the paste would do.
    #[serde(default)]
    merge: bool,
}

async fn paste(
    State(app): State<App>,
    Extension(s): Extension<Session>,
    addr: Addr,
    body: axum::body::Bytes,
) -> Response {
    if let Err(r) = require_edit(&app, &s) {
        return r;
    }
    let body: PasteBody = match parse_body(&body, "{\"text\", \"replace\", \"merge\"}") {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Some(d) = app.inner.drafts.get(&s.user) else {
        return no_draft();
    };
    let doc = match netedit::to_doc(&d.config) {
        Ok(doc) => doc,
        Err(e) => return error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    };
    let pasted = match netedit::paste(
        &doc,
        &body.text,
        body.replace,
        d.config.version,
        d.config.admin_key,
    ) {
        Ok(p) => p,
        Err(errors) => {
            if body.merge {
                audit_config(
                    &app,
                    &s,
                    &addr,
                    Record {
                        action: "draft_paste",
                        result: "refused",
                        detail: errors.first().map(|e| e.message.clone()),
                        base_head: Some(&d.base_head),
                        new_head: None,
                    },
                );
            }
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                Json(json!({ "error": "the pasted text cannot be merged", "errors": errors })),
            )
                .into_response();
        }
    };
    let diff = netdiff::diff(&d.config, &pasted.config);
    if !body.merge {
        return Json(json!({
            "items": pasted.items,
            "diff": diff,
            "problems": netedit::problems(&pasted.config, app.network_rules()),
        }))
        .into_response();
    }
    let summary = pasted
        .items
        .iter()
        .filter(|i| i.action != "unchanged")
        .map(|i| format!("{} {}", i.action, i.what))
        .collect::<Vec<_>>()
        .join("; ");
    let label = format!(
        "Paste: {}",
        if summary.is_empty() {
            "no change"
        } else {
            &summary
        }
    );
    if pasted.config != d.config {
        app.inner.drafts.with(&s.user, |draft| {
            draft.change(
                label.clone(),
                draft.base_head.clone(),
                draft.base.clone(),
                pasted.config,
            );
        });
    }
    audit_config(
        &app,
        &s,
        &addr,
        Record {
            action: "draft_paste",
            result: "ok",
            detail: Some(label),
            base_head: Some(&d.base_head),
            new_head: None,
        },
    );
    editor(State(app), Extension(s)).await
}

async fn rebase(State(app): State<App>, Extension(s): Extension<Session>, addr: Addr) -> Response {
    if let Err(r) = require_edit(&app, &s) {
        return r;
    }
    let Some(d) = app.inner.drafts.get(&s.user) else {
        return no_draft();
    };
    let r = match running(&app).await {
        Ok(Some(r)) => r,
        Ok(None) => return error(StatusCode::CONFLICT, "the hub runs no signed config"),
        Err(resp) => return resp,
    };
    if r.head == d.base_head {
        return error(
            StatusCode::CONFLICT,
            "the draft is based on the running head already",
        );
    }
    let (config, conflicts) = match netedit::rebase(&d.base, &d.config, &r.config) {
        Ok(m) => m,
        Err(e) => {
            audit_config(
                &app,
                &s,
                &addr,
                Record {
                    action: "draft_rebase",
                    result: "refused",
                    detail: Some(e.clone()),
                    base_head: Some(&d.base_head),
                    new_head: Some(&r.head),
                },
            );
            return error(StatusCode::UNPROCESSABLE_ENTITY, e);
        }
    };
    let label = format!(
        "Rebased onto version {} ({} conflict{})",
        r.version,
        conflicts.len(),
        if conflicts.len() == 1 { "" } else { "s" }
    );
    app.inner.drafts.with(&s.user, |draft| {
        draft.change(label.clone(), r.head.clone(), r.config.clone(), config);
    });
    audit_config(
        &app,
        &s,
        &addr,
        Record {
            action: "draft_rebase",
            result: "ok",
            detail: Some(label),
            base_head: Some(&d.base_head),
            new_head: Some(&r.head),
        },
    );
    match editor_json(&app, &s).await {
        Ok(editor) => Json(json!({ "editor": editor, "conflicts": conflicts })).into_response(),
        Err(r) => r,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Review and apply

/// What a signature covers: the draft's base and its config (the version is stamped at signing).
fn digest(d: &Draft) -> String {
    let mut h = Sha256::new();
    h.update(d.base_head.as_bytes());
    h.update(b"\n");
    h.update(serde_json::to_vec(&d.config).unwrap_or_default());
    hex::encode(h.finalize())
}

/// The version a config signed now gets: the signing time, above the base's version.
fn signing_version(base: &NetConfig) -> u64 {
    unix_ms().max(base.version + 1)
}

fn has_danger(diff: &netdiff::ConfigDiff) -> bool {
    diff.warnings
        .iter()
        .any(|w| w.level == netdiff::Level::Danger)
}

async fn review(State(app): State<App>, Extension(s): Extension<Session>) -> Response {
    let Some(d) = app.inner.drafts.get(&s.user) else {
        return no_draft();
    };
    let running = app.inner.hub.network_config().await.ok().flatten();
    let diff = netdiff::diff(&d.base, &d.config);
    Json(json!({
        "base_head": d.base_head,
        "base_version": d.base.version,
        "version": signing_version(&d.base),
        "digest": digest(&d),
        "diff": diff,
        "danger": has_danger(&diff),
        "problems": netedit::problems(&d.config, app.network_rules()),
        "stale": running.as_ref().is_some_and(|r| r.head != d.base_head),
        "apply": apply_status(&app, &s, running.as_ref().map(|r| &r.config)),
    }))
    .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyBody {
    /// The review's digest: what the admin read.
    digest: String,
    /// The admin read the danger warnings.
    #[serde(default)]
    confirm_danger: bool,
}

fn refuse(status: StatusCode, outcome: &str, message: impl Into<String>) -> Response {
    let message = message.into();
    (
        status,
        Json(json!({ "outcome": outcome, "error": message })),
    )
        .into_response()
}

async fn apply(
    State(app): State<App>,
    Extension(s): Extension<Session>,
    addr: Addr,
    body: axum::body::Bytes,
) -> Response {
    if let Err(r) = require_edit(&app, &s) {
        return r;
    }
    let body: ApplyBody = match parse_body(&body, "{\"digest\", \"confirm_danger\"}") {
        Ok(b) => b,
        Err(r) => return r,
    };
    let Some(d) = app.inner.drafts.get(&s.user) else {
        return no_draft();
    };
    let record = |result: &str, detail: Option<String>, new_head: Option<&str>| {
        audit_config(
            &app,
            &s,
            &addr,
            Record {
                action: "apply",
                result,
                detail,
                base_head: Some(&d.base_head),
                new_head,
            },
        );
    };
    if body.digest != digest(&d) {
        return refuse(
            StatusCode::CONFLICT,
            "changed",
            "the draft changed since the review: review it again",
        );
    }
    let diff = netdiff::diff(&d.base, &d.config);
    if diff.is_empty() {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid",
            "the draft has no changes",
        );
    }
    let problems = netedit::problems(&d.config, app.network_rules());
    if !problems.is_empty() {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid",
            format!("the config would be refused: {}", problems.join("; ")),
        );
    }
    if has_danger(&diff) && !body.confirm_danger {
        return refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "unconfirmed",
            "the diff has danger warnings: confirm that you read them",
        );
    }
    let running = match running(&app).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let status = apply_status(&app, &s, running.as_ref().map(|r| &r.config));
    if status["enabled"] != true {
        let why = status["reasons"][0].as_str().unwrap_or("apply is disabled");
        return refuse(StatusCode::FORBIDDEN, "disabled", why);
    }
    let Some(path) = &app.inner.cfg.network_admin_key else {
        return refuse(
            StatusCode::FORBIDDEN,
            "disabled",
            "no network admin key configured",
        );
    };
    let secret = match netadmin::read_secret(path) {
        Ok(k) => k,
        Err(e) => return refuse(StatusCode::FORBIDDEN, "disabled", format!("{e:#}")),
    };
    if netconfig::public_key(&secret) != d.base.admin_key {
        return refuse(
            StatusCode::FORBIDDEN,
            "disabled",
            "the network admin key is not the draft base's admin_key",
        );
    }

    let mut config = d.config.clone();
    config.version = signing_version(&d.base);
    let version = config.version;
    let signed = match netadmin::sign(config, &secret) {
        Ok(signed) => signed,
        Err(e) => {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid",
                format!("{e:#}"),
            );
        }
    };
    let signature = signed.signature_bytes().unwrap_or_default();
    audit_config(
        &app,
        &s,
        &addr,
        Record {
            action: "sign",
            result: "ok",
            detail: Some(format!("version {version}")),
            base_head: Some(&d.base_head),
            new_head: None,
        },
    );

    let (status, answer) = match app
        .inner
        .hub
        .post_network_config(&signed, &d.base_head)
        .await
    {
        Ok(r) => r,
        Err(e) => {
            record("error", Some(format!("{e:#}")), None);
            return refuse(StatusCode::BAD_GATEWAY, "error", format!("{e:#}"));
        }
    };
    match status.as_u16() {
        200 | 202 => {}
        412 => return stale(&app, &d, answer, record).await,
        409 => {
            let reason = answer["error"].as_str().unwrap_or("refused").to_string();
            record("refused", Some(reason.clone()), None);
            return refuse(
                StatusCode::CONFLICT,
                "refused",
                format!("the network refused the config: {reason}"),
            );
        }
        _ => {
            let why = format!("the hub answered {status}: {answer}");
            record("error", Some(why.clone()), None);
            return refuse(StatusCode::BAD_GATEWAY, "error", why);
        }
    }

    // Read the outcome back from the chain once the head reaches our version (or the wait ends).
    let deadline = tokio::time::Instant::now() + OUTCOME_WAIT;
    loop {
        let head_version = app
            .inner
            .hub
            .network_config()
            .await
            .ok()
            .flatten()
            .map_or(0, |r| r.version);
        if head_version >= version || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(POLL).await;
    }
    let chain = match app.inner.hub.network_chain().await {
        Ok(c) => c,
        Err(e) => {
            record("posted", Some(format!("chain unreadable: {e:#}")), None);
            return refuse(
                StatusCode::BAD_GATEWAY,
                "error",
                format!("posted, but the chain cannot be read: {e:#}"),
            );
        }
    };
    let base_id = match entry_id(&d.base_head) {
        Some(id) => id,
        None => return error(StatusCode::INTERNAL_SERVER_ERROR, "bad base head"),
    };
    let outcome = netedit::classify(&chain, base_id, &signature, version);
    let new_head = netconfig::chain_head_id(&chain).map(|h| hex::encode(h.0));
    let mut reply = serde_json::to_value(&outcome).unwrap_or(Value::Null);
    reply["version"] = json!(version);
    reply["acknowledged"] = answer["confirmed"].clone();

    match &outcome {
        Outcome::Applied { .. } => {
            app.inner.drafts.discard(&s.user);
            reply["confirmed"] = confirmations(&app, &signed.config).await;
        }
        Outcome::AppliedOverUnseen { parent, .. } => {
            reply["confirmed"] = confirmations(&app, &signed.config).await;
            // What the unseen config changed (from our base) is overwritten: load it into a new draft on the new
            // head, for the admin to review and apply again.
            let theirs = parent
                .as_deref()
                .and_then(|p| netedit::config_at(&chain, p).ok());
            reply["overwritten"] = theirs
                .as_ref()
                .map_or(Value::Null, |t| json!(netdiff::diff(&d.base, t)));
            let recovered = theirs.and_then(|t| {
                netedit::rebase(&d.base, &t, &signed.config)
                    .ok()
                    .filter(|(c, _)| *c != signed.config)
            });
            match (recovered, &new_head) {
                (Some((config, conflicts)), Some(head)) => {
                    let mut draft = Draft::new(head, signed.config.clone(), unix_ms());
                    draft.change(
                        "Re-applied the overwritten change".into(),
                        head.clone(),
                        signed.config.clone(),
                        config,
                    );
                    app.inner.drafts.put(&s.user, draft);
                    reply["recovery"] = json!({ "loaded": true, "conflicts": conflicts });
                }
                _ => {
                    app.inner.drafts.discard(&s.user);
                    reply["recovery"] = json!({ "loaded": false });
                }
            }
        }
        Outcome::Overtaken { .. } | Outcome::Pending { .. } => {}
    }
    record(
        outcome.name(),
        Some(format!("version {version}")),
        new_head.as_deref(),
    );
    Json(reply).into_response()
}

fn entry_id(hex_id: &str) -> Option<EntryId> {
    let mut id = [0u8; 32];
    hex::decode_to_slice(hex_id, &mut id).ok()?;
    Some(EntryId(id))
}

/// A `412`: the head moved since the draft was started. The three-way diff for the admin: what the new head changed
/// from the draft's base, and what the draft changes.
async fn stale(
    app: &App,
    d: &Draft,
    answer: Value,
    record: impl Fn(&str, Option<String>, Option<&str>),
) -> Response {
    let current = app.inner.hub.network_config().await.ok().flatten();
    let head = current
        .as_ref()
        .map(|r| r.head.clone())
        .or_else(|| answer["head"].as_str().map(str::to_string));
    record("stale", None, head.as_deref());
    (
        StatusCode::PRECONDITION_FAILED,
        Json(json!({
            "outcome": "stale",
            "error": "the network config changed since this draft was started",
            "head": head,
            "head_version": current.as_ref().map(|r| r.version),
            "theirs": current.as_ref().map(|r| netdiff::diff(&d.base, &r.config)),
            "ours": netdiff::diff(&d.base, &d.config),
        })),
    )
        .into_response()
}

/// How many members show (in their beacons, through the hub's `/summary`) that they applied every event the hub had
/// once the new config took effect, waiting up to [`CONFIRM_WAIT`] for all reachable ones.
async fn confirmations(app: &App, config: &NetConfig) -> Value {
    let members: Vec<u32> = config.members.iter().map(|m| m.id.0).collect();
    let deadline = tokio::time::Instant::now() + CONFIRM_WAIT;
    let mut threshold: Option<u64> = None;
    let mut last = json!({ "members": 0, "of": members.len() });
    loop {
        let Ok(summary) = app.inner.hub.summary().await else {
            return last;
        };
        let applied = |id: u32| {
            summary
                .mesh
                .iter()
                .find(|m| m.id.0 == id)
                .and_then(|m| m.applied)
        };
        let Some(t) = threshold.or_else(|| applied(summary.server_id.0)) else {
            return Value::Null;
        };
        threshold = Some(t);
        let confirmed: Vec<u32> = members
            .iter()
            .copied()
            .filter(|&id| applied(id).is_some_and(|a| a >= t))
            .collect();
        let reachable = members
            .iter()
            .filter(|&&id| summary.mesh.iter().any(|m| m.id.0 == id && m.reachable))
            .count();
        last = json!({ "members": confirmed.len(), "of": members.len(), "reachable": reachable });
        if confirmed.len() >= reachable || tokio::time::Instant::now() >= deadline {
            return last;
        }
        tokio::time::sleep(POLL).await;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// History

async fn chain(State(app): State<App>) -> Response {
    match app.inner.hub.network_chain().await {
        Ok(chain) => Json(json!({ "entries": netedit::history(&chain) })).into_response(),
        Err(e) => error(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct DiffQuery {
    from: String,
    to: String,
}

async fn chain_diff(State(app): State<App>, Query(q): Query<DiffQuery>) -> Response {
    let chain = match app.inner.hub.network_chain().await {
        Ok(c) => c,
        Err(e) => return error(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    };
    let from = match netedit::config_at(&chain, &q.from) {
        Ok(c) => c,
        Err(e) => return error(StatusCode::NOT_FOUND, e),
    };
    let to = match netedit::config_at(&chain, &q.to) {
        Ok(c) => c,
        Err(e) => return error(StatusCode::NOT_FOUND, e),
    };
    Json(json!({
        "from": { "id": q.from, "version": from.version },
        "to": { "id": q.to, "version": to.version },
        "diff": netdiff::diff(&from, &to),
    }))
    .into_response()
}

async fn chain_toml(State(app): State<App>, Path(id): Path<String>) -> Response {
    let chain = match app.inner.hub.network_chain().await {
        Ok(c) => c,
        Err(e) => return error(StatusCode::BAD_GATEWAY, format!("{e:#}")),
    };
    let config = match netedit::config_at(&chain, &id) {
        Ok(c) => c,
        Err(e) => return error(StatusCode::NOT_FOUND, e),
    };
    match netadmin::to_network_toml(&config) {
        Ok(text) => {
            Json(json!({ "id": id, "version": config.version, "toml": text })).into_response()
        }
        Err(e) => error(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

#[cfg(test)]
mod tests;
