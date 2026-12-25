//! The editor's routes against a stub hub that keeps a real chain and checks `If-Match` and signatures as a node
//! does: roles, the key checks, edits, paste, review with danger gating, apply and its outcome, a stale draft and
//! its rebase, and the history.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{HeaderMap, header};
use axum::routing::get;
use ircu3_core::netconfig::{SignedNetConfig, linear_chain};
use reqwest::StatusCode;
use serde_json::{Value, json};

use super::*;
use crate::AppConfig;
use crate::netedit::tests::base_config;
use crate::session::{self, tests::users};

const SECRET: [u8; 32] = [7; 32];

/// A hub with a linear chain of signed configs.
#[derive(Clone, Default)]
struct StubHub {
    chain: Arc<Mutex<Vec<SignedNetConfig>>>,
}

impl StubHub {
    fn entries(&self) -> Vec<netconfig::ChainEntry> {
        linear_chain(self.chain.lock().expect("lock").clone())
    }

    fn head(&self) -> Option<String> {
        netconfig::chain_head_id(&self.entries()).map(|h| hex::encode(h.0))
    }

    /// Appends `config` signed by the admin key, as a post at another member would.
    fn push(&self, config: NetConfig) {
        let signature = config.sign(&SECRET).to_vec();
        self.chain.lock().expect("lock").push(SignedNetConfig {
            config,
            signature,
            votes: 3,
        });
    }

    fn current(&self) -> Option<NetConfig> {
        self.chain
            .lock()
            .expect("lock")
            .last()
            .map(|s| s.config.clone())
    }
}

async fn stub_post(hub: StubHub, headers: HeaderMap, body: axum::body::Bytes) -> Response {
    let signed: netadmin::SignedConfig = serde_json::from_slice(&body).expect("signed config");
    let want = headers
        .get(header::IF_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.trim_matches('"').to_string());
    if want != hub.head() {
        return (
            StatusCode::PRECONDITION_FAILED,
            Json(json!({"accepted": false, "error": "stale", "head": hub.head()})),
        )
            .into_response();
    }
    let sig = signed.signature_bytes().expect("signature");
    let current = hub.current();
    if let Err(why) = netconfig::accepts_signed(
        current.as_ref(),
        &signed.config,
        &sig,
        ircu3_core::rules::INITIAL_RULES,
    ) {
        return (
            StatusCode::CONFLICT,
            Json(json!({"accepted": false, "error": why.to_string()})),
        )
            .into_response();
    }
    hub.chain.lock().expect("lock").push(SignedNetConfig {
        config: signed.config,
        signature: sig,
        votes: 3,
    });
    Json(json!({"accepted": true, "confirmed": true, "origin": 1, "seq": 9})).into_response()
}

async fn start_hub(hub: StubHub) -> String {
    let get_config = {
        let hub = hub.clone();
        move || {
            let hub = hub.clone();
            async move {
                match (hub.head(), hub.current()) {
                    (Some(head), Some(c)) => {
                        Json(json!({"head": head, "version": c.version, "config": c}))
                            .into_response()
                    }
                    _ => (
                        StatusCode::NOT_FOUND,
                        Json(json!({"error": "no signed network config"})),
                    )
                        .into_response(),
                }
            }
        }
    };
    let get_chain = {
        let hub = hub.clone();
        move || {
            let hub = hub.clone();
            async move { Json(json!({"chain": hub.entries()})) }
        }
    };
    let post = {
        let hub = hub.clone();
        move |headers: HeaderMap, body: axum::body::Bytes| stub_post(hub.clone(), headers, body)
    };
    let summary = {
        let hub = hub.clone();
        move || {
            let hub = hub.clone();
            async move { Json(summary(hub.current().map(|c| c.version))) }
        }
    };
    let router = Router::new()
        .route("/network-config", get(get_config).post(post))
        .route("/network-chain", get(get_chain))
        .route("/summary", get(summary));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, router).await });
    format!("http://{addr}")
}

fn summary(version: Option<u64>) -> Value {
    let mesh = |id: u32, name: &str| {
        json!({"id": id, "name": name, "incarnation": 5, "reachable": true, "heard_ms_ago": 10,
            "interval_ms": 500, "branch": null, "max_rules_version": 1, "rules_version": 1,
            "state_digest": "d1", "applied": 7, "links": [], "hears": []})
    };
    json!({
        "server_name": "hub1", "server_id": 1, "incarnation": 5, "ready": true, "halted": null,
        "stalled": false, "phase": "ready", "rules_version": 1, "majority": true, "net_version": version,
        "net_members": [], "net_links": [], "state_hash": "ab", "log_len": 0, "links": [],
        "reachable": [1, 2], "visible": [1, 2], "user_count": 0, "channel_count": 0, "servers": [],
        "users": [], "channels": [],
        "mesh": [mesh(1, "hub1"), mesh(2, "hub2"), mesh(101, "leaf1")],
    })
}

/// A private key file in a fresh directory.
fn key_file(tag: &str, secret: &[u8; 32]) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("ircu3-admin-netkey-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("admin.key");
    netadmin::write_secret(&path, secret).expect("key");
    path
}

struct Env {
    hub: StubHub,
    url: String,
    audit: std::path::PathBuf,
}

async fn env(tag: &str, key: Option<[u8; 32]>) -> Env {
    let hub = StubHub::default();
    hub.push(base_config());
    let hub_url = start_hub(hub.clone()).await;
    let mut cfg = AppConfig::local(&hub_url, None);
    cfg.read_only = false;
    cfg.users = users();
    cfg.network_admin_key = key.map(|k| key_file(tag, &k));
    let audit = std::env::temp_dir().join(format!(
        "ircu3-admin-netaudit-{tag}-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&audit);
    cfg.audit_log = Some(audit.clone());
    let app = App::new(cfg).expect("app");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    tokio::spawn(crate::serve::serve(listener, app.router(), None));
    Env { hub, url, audit }
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()
        .expect("client")
}

/// A logged-in browser.
struct Browser {
    url: String,
    cookie: String,
    csrf: String,
}

impl Browser {
    async fn login(url: &str, name: &str) -> Browser {
        let resp = http()
            .post(format!("{url}/api/login"))
            .json(&json!({"name": name, "password": format!("{name}-pw")}))
            .send()
            .await
            .expect("login");
        assert_eq!(resp.status(), StatusCode::OK);
        let cookie = resp.headers()[header::SET_COOKIE]
            .to_str()
            .expect("cookie")
            .split(';')
            .next()
            .expect("pair")
            .to_string();
        let body: Value = resp.json().await.expect("json");
        Browser {
            url: url.into(),
            cookie,
            csrf: body["csrf"].as_str().expect("csrf").into(),
        }
    }

    async fn get(&self, path: &str) -> (StatusCode, Value) {
        let resp = http()
            .get(format!("{}{path}", self.url))
            .header(header::COOKIE, &self.cookie)
            .send()
            .await
            .expect("get");
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let resp = http()
            .post(format!("{}{path}", self.url))
            .header(header::COOKIE, &self.cookie)
            .header(session::CSRF_HEADER, &self.csrf)
            .json(&body)
            .send()
            .await
            .expect("post");
        let status = resp.status();
        (status, resp.json().await.unwrap_or(Value::Null))
    }

    async fn ok(&self, path: &str, body: Value) -> Value {
        let (status, v) = self.post(path, body).await;
        assert_eq!(status, StatusCode::OK, "{path}: {v}");
        v
    }

    async fn edit(&self, edit: Value) -> Value {
        self.ok("/api/network/draft/edit", json!({ "edit": edit }))
            .await
    }

    async fn review(&self) -> Value {
        let (status, v) = self.get("/api/network/review").await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v
    }

    async fn apply(&self, confirm_danger: bool) -> (StatusCode, Value) {
        let digest = self.review().await["digest"].clone();
        self.post(
            "/api/network/apply",
            json!({"digest": digest, "confirm_danger": confirm_danger}),
        )
        .await
    }
}

fn audit_actions(path: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|l| serde_json::from_str(l).expect("record"))
        .collect()
}

#[tokio::test]
async fn an_edit_is_reviewed_signed_applied_and_audited() {
    let env = env("flow", Some(SECRET)).await;
    let alice = Browser::login(&env.url, "alice").await;
    let (status, v) = alice.get("/api/network/editor").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["draft"], Value::Null);
    assert_eq!(v["can_edit"], true);
    assert_eq!(v["apply"]["enabled"], true, "{v}");
    assert_eq!(v["running"]["doc"]["network"]["name"], "testnet");
    assert!(
        v["privileges"]
            .as_array()
            .is_some_and(|p| p.iter().any(|x| x == "kill"))
    );
    let base_head = env.hub.head().expect("head");

    // No draft yet: edits are refused.
    let (status, _) = alice
        .post(
            "/api/network/draft/edit",
            json!({"edit": {"op": "set", "section": "jupe", "value": {"nick": ["X"]}}}),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let v = alice.ok("/api/network/draft/start", json!({})).await;
    assert_eq!(v["draft"]["base_head"], base_head);
    assert_eq!(v["draft"]["change_count"], 0);
    let v = alice
        .edit(json!({"op": "set", "section": "jupe", "value": {"nick": ["Spam"]}}))
        .await;
    assert_eq!(v["draft"]["changes"][0], "Nick jupes: set");
    assert_eq!(v["draft"]["status"]["jupe"]["changed"], true);
    assert!(
        v["draft"]["toml"]["jupe"]
            .as_str()
            .is_some_and(|t| t.contains("Spam"))
    );
    // A refused edit leaves the draft as it was.
    let (status, e) = alice
        .post(
            "/api/network/draft/edit",
            json!({"edit": {"op": "set", "section": "limits", "value": {"nicklen": "x"}}}),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        e["error"].as_str().is_some_and(|m| m.contains("nicklen")),
        "{e}"
    );

    let r = alice.review().await;
    assert_eq!(r["danger"], false);
    assert_eq!(r["problems"], json!([]));
    assert!(r["version"].as_u64().is_some_and(|v| v > 1));
    let paths: Vec<&str> = r["diff"]["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .filter_map(|c| c["path"].as_str())
        .collect();
    assert_eq!(paths, ["nick_jupes[Spam]"]);

    // A stale digest (the draft changed since the review) is refused.
    let (status, v) = alice
        .post(
            "/api/network/apply",
            json!({"digest": "00", "confirm_danger": false}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert_eq!(v["outcome"], "changed");

    let (status, v) = alice.apply(false).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "applied", "{v}");
    let new_head = env.hub.head().expect("head");
    assert_eq!(v["head"], new_head);
    assert_eq!(v["confirmed"]["members"], 3, "{v}");
    assert_eq!(env.hub.current().expect("config").nick_jupes, ["Spam"]);
    // The draft is spent.
    let (_, v) = alice.get("/api/network/editor").await;
    assert_eq!(v["draft"], Value::Null);

    let records = audit_actions(&env.audit);
    let config: Vec<(&str, &str)> = records
        .iter()
        .filter(|r| r["action"] != "login")
        .map(|r| {
            (
                r["action"].as_str().unwrap_or(""),
                r["result"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        config,
        [
            ("draft_start", "ok"),
            ("draft_edit", "ok"),
            ("sign", "ok"),
            ("apply", "applied")
        ]
    );
    let apply = records.last().expect("apply");
    assert_eq!(apply["user"], "alice");
    assert_eq!(apply["base_head"], base_head);
    assert_eq!(apply["new_head"], new_head);

    // The audit page lists them.
    let (_, page) = alice.get("/api/audit").await;
    assert_eq!(page["entries"][0]["action"], "apply");
}

#[tokio::test]
async fn danger_warnings_need_a_confirmation() {
    let env = env("danger", Some(SECRET)).await;
    let alice = Browser::login(&env.url, "alice").await;
    alice.ok("/api/network/draft/start", json!({})).await;
    let v = alice
        .edit(json!({"op": "remove", "section": "member", "key": "101"}))
        .await;
    assert!(
        v["draft"]["changes"][0]
            .as_str()
            .is_some_and(|l| l.contains("with link hub1 ~ leaf1")),
        "{v}"
    );
    let r = alice.review().await;
    assert_eq!(r["danger"], true, "{r}");
    let (status, v) = alice.apply(false).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(v["outcome"], "unconfirmed");
    let (status, v) = alice.apply(true).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "applied");
    assert_eq!(env.hub.current().expect("config").members.len(), 2);
}

#[tokio::test]
async fn viewers_read_but_never_edit_or_apply() {
    let env = env("viewer", Some(SECRET)).await;
    let victor = Browser::login(&env.url, "victor").await;
    let (status, v) = victor.get("/api/network/editor").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["can_edit"], false);
    assert_eq!(v["apply"]["enabled"], false);
    assert!(
        v["apply"]["reasons"][0]
            .as_str()
            .is_some_and(|r| r.contains("viewer")),
        "{v}"
    );
    for path in [
        "/api/network/draft/start",
        "/api/network/draft/edit",
        "/api/network/draft/paste",
        "/api/network/draft/undo",
        "/api/network/apply",
    ] {
        let (status, _) = victor.post(path, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    // The history is readable.
    let (status, h) = victor.get("/api/network/chain").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h["entries"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn without_the_key_nothing_can_be_changed() {
    let env = env("nokey", None).await;
    let alice = Browser::login(&env.url, "alice").await;
    let (status, v) = alice.get("/api/network/editor").await;
    assert_eq!(status, StatusCode::OK, "the config is still shown: {v}");
    assert_eq!(v["running"]["doc"]["network"]["name"], "testnet");
    assert_eq!(v["can_edit"], false, "{v}");
    assert_eq!(v["apply"]["enabled"], false);
    for path in ["/api/network/draft/start", "/api/network/draft/paste"] {
        let (status, v) = alice.post(path, json!({})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {v}");
        assert!(
            v["error"].as_str().is_some_and(|e| e.contains("read-only")),
            "{path}: {v}"
        );
    }
    let (status, _) = alice.get("/api/network/chain").await;
    assert_eq!(status, StatusCode::OK, "history stays readable");
    assert_eq!(env.hub.entries().len(), 1, "nothing posted");
}

#[tokio::test]
async fn with_another_key_drafts_work_but_apply_is_disabled() {
    let env = env("otherkey", Some([9u8; 32])).await;
    let alice = Browser::login(&env.url, "alice").await;
    let (_, v) = alice.get("/api/network/editor").await;
    assert_eq!(v["apply"]["enabled"], false);
    assert!(
        v["apply"]["reasons"][0]
            .as_str()
            .is_some_and(|r| r.contains("is not the running config's admin_key")),
        "{v}"
    );
    alice.ok("/api/network/draft/start", json!({})).await;
    alice
        .edit(json!({"op": "set", "section": "jupe", "value": {"nick": ["X"]}}))
        .await;
    let r = alice.review().await;
    assert_eq!(r["diff"]["changes"].as_array().map(Vec::len), Some(1));
    assert_eq!(r["apply"]["enabled"], false);
    let (status, v) = alice.apply(false).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["outcome"], "disabled");
    assert_eq!(env.hub.entries().len(), 1, "nothing posted");
}

#[tokio::test]
async fn a_stale_draft_gets_the_three_way_diff_and_rebases() {
    let env = env("stale", Some(SECRET)).await;
    let alice = Browser::login(&env.url, "alice").await;
    alice.ok("/api/network/draft/start", json!({})).await;
    let mut features = alice.get("/api/network/editor").await.1["draft"]["doc"]["features"].clone();
    features["monitor"] = json!(true);
    alice
        .edit(json!({"op": "set", "section": "features", "value": features}))
        .await;

    // Someone posts at another member in between.
    let mut theirs = base_config();
    theirs.version = 2;
    theirs.limits.nicklen = 15;
    env.hub.push(theirs);

    let (status, v) = alice.apply(false).await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{v}");
    assert_eq!(v["outcome"], "stale");
    assert_eq!(v["head"], env.hub.head().expect("head"));
    assert_eq!(v["theirs"]["changes"][1]["path"], "limits.nicklen", "{v}");
    assert_eq!(v["ours"]["changes"][0]["path"], "features.monitor", "{v}");
    let (_, e) = alice.get("/api/network/editor").await;
    assert_eq!(e["draft"]["stale"], true);

    let v = alice.ok("/api/network/draft/rebase", json!({})).await;
    assert_eq!(v["conflicts"], json!([]));
    assert_eq!(v["editor"]["draft"]["stale"], false);
    assert_eq!(
        v["editor"]["draft"]["base_head"],
        env.hub.head().expect("head")
    );
    let (status, v) = alice.apply(false).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["outcome"], "applied");
    let now = env.hub.current().expect("config");
    assert!(now.features.monitor);
    assert_eq!(now.limits.nicklen, 15, "their change is kept");
    let records = audit_actions(&env.audit);
    assert!(
        records
            .iter()
            .any(|r| r["action"] == "apply" && r["result"] == "stale")
    );
    assert!(
        records
            .iter()
            .any(|r| r["action"] == "draft_rebase" && r["result"] == "ok")
    );
}

#[tokio::test]
async fn a_form_edit_is_checked_before_it_is_saved() {
    let env = env("check", Some(SECRET)).await;
    let alice = Browser::login(&env.url, "alice").await;
    alice.ok("/api/network/draft/start", json!({})).await;
    // ircu2's example.conf jupe list, pasted as a TOML array with comments over several lines.
    let text = "[\n  \"A\", \"B\", \"{\", \"|\", \"}\", \"~\", \"-\", \"_\", \"`\",  # one letter\n  \
                \"EuWorld\", \"UWorld\", \"uworld\",\n]";
    let jupe = json!({"op": "set", "section": "jupe", "value": {"nick": text}});

    // A check says what the edit would do and changes nothing.
    let v = alice
        .ok(
            "/api/network/draft/edit",
            json!({"edit": jupe, "check": true}),
        )
        .await;
    assert_eq!(v["label"], "Nick jupes: set");
    assert_eq!(
        v["value"]["nick"],
        json!([
            "A", "B", "{", "|", "}", "~", "-", "_", "`", "EuWorld", "UWorld"
        ])
    );
    assert_eq!(
        v["notes"],
        json!(["Nick jupes: dropped 1 duplicate: uworld"])
    );
    assert_eq!(v["changed"], true);
    assert_eq!(v["problems"], json!([]));
    assert!(
        v["diff"]["changes"]
            .as_array()
            .is_some_and(|c| c.iter().any(|c| c["path"] == "nick_jupes[EuWorld]")),
        "{v}"
    );
    let (_, e) = alice.get("/api/network/editor").await;
    assert_eq!(e["draft"]["change_count"], 0);

    // Saved, the answer says what was done.
    let v = alice.edit(jupe.clone()).await;
    assert_eq!(
        v["edit"],
        json!({"label": "Nick jupes: set", "changed": true})
    );
    assert_eq!(v["draft"]["doc"]["jupe"]["nick"][9], "EuWorld");
    // The same again changes nothing, and says so.
    let v = alice.edit(jupe).await;
    assert_eq!(v["edit"]["changed"], false);
    let v = alice
        .ok(
            "/api/network/draft/edit",
            json!({"edit": {"op": "set", "section": "jupe", "value": {"nick": "A B"}}, "check": true}),
        )
        .await;
    assert_eq!(v["changed"], true);

    // A refused check, and a refused save, give the reason.
    let many: Vec<String> = (0..65).map(|i| format!("n{i}")).collect();
    for check in [true, false] {
        let (status, e) = alice
            .post(
                "/api/network/draft/edit",
                json!({"edit": {"op": "set", "section": "jupe", "value": {"nick": many.join("\n")}}, "check": check}),
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(
            e["error"]
                .as_str()
                .is_some_and(|m| m.contains("at most 64")),
            "{e}"
        );
    }
    let (status, e) = alice
        .post(
            "/api/network/draft/edit",
            json!({"edit": {"op": "set", "section": "jupe", "value": {"nick": "\"Good\",\n\"bad nick\""}}, "check": true}),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        e["error"]
            .as_str()
            .is_some_and(|m| m.contains("\"bad nick\"")),
        "{e}"
    );
}

#[tokio::test]
async fn paste_previews_merges_and_points_at_errors() {
    let env = env("paste", Some(SECRET)).await;
    let alice = Browser::login(&env.url, "alice").await;
    alice.ok("/api/network/draft/start", json!({})).await;
    let text = "[[member]]\nname = \"leaf2\"\nid = 102\nrole = \"leaf\"\n\
                cert_sha256 = \"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee\"\n\n\
                [[link]]\na = \"leaf2\"\nb = \"hub1\"\n";
    let v = alice
        .ok(
            "/api/network/draft/paste",
            json!({"text": text, "merge": false}),
        )
        .await;
    assert_eq!(v["items"][1]["what"], "member leaf2 (id 102)");
    assert_eq!(v["items"][1]["action"], "added");
    assert_eq!(v["problems"], json!([]));
    // A preview changes nothing.
    let (_, e) = alice.get("/api/network/editor").await;
    assert_eq!(e["draft"]["change_count"], 0);
    let v = alice
        .ok(
            "/api/network/draft/paste",
            json!({"text": text, "merge": true}),
        )
        .await;
    assert_eq!(v["draft"]["status"]["member"]["entries"]["102"], "added");
    assert!(
        v["draft"]["changes"][0]
            .as_str()
            .is_some_and(|l| l.starts_with("Paste: "))
    );
    // The same member again is refused.
    let (status, v) = alice
        .post(
            "/api/network/draft/paste",
            json!({"text": text, "merge": true}),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(
        v["errors"][0]["message"]
            .as_str()
            .is_some_and(|m| m.contains("exists already")),
        "{v}"
    );
    let (status, v) = alice
        .post(
            "/api/network/draft/paste",
            json!({"text": "[settings]\nhost_hiding = maybe\n"}),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(v["errors"][0]["line"], 2, "{v}");

    // Undo takes the paste back; discard drops the draft.
    let v = alice.ok("/api/network/draft/undo", json!({})).await;
    assert_eq!(v["draft"]["change_count"], 0);
    let (status, _) = alice.post("/api/network/draft/undo", json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let v = alice.ok("/api/network/draft/discard", json!({})).await;
    assert_eq!(v["draft"], Value::Null);
}

#[tokio::test]
async fn history_diffs_exports_and_loads_any_version() {
    let env = env("history", Some(SECRET)).await;
    let mut v2 = base_config();
    v2.version = 2;
    v2.nick_jupes = vec!["Spam".into()];
    env.hub.push(v2);
    let alice = Browser::login(&env.url, "alice").await;
    let (_, h) = alice.get("/api/network/chain").await;
    let entries = h["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["version"], 2);
    assert_eq!(entries[0]["head"], true);
    let (new, old) = (
        entries[0]["id"].as_str().expect("id"),
        entries[1]["id"].as_str().expect("id"),
    );
    let (status, d) = alice
        .get(&format!("/api/network/chain/diff?from={old}&to={new}"))
        .await;
    assert_eq!(status, StatusCode::OK);
    let paths: Vec<&str> = d["diff"]["changes"]
        .as_array()
        .expect("changes")
        .iter()
        .filter_map(|c| c["path"].as_str())
        .collect();
    assert_eq!(paths, ["version", "nick_jupes[Spam]"]);
    let (status, t) = alice.get(&format!("/api/network/chain/{old}/toml")).await;
    assert_eq!(status, StatusCode::OK);
    let text = t["toml"].as_str().expect("toml");
    let back = netadmin::net_config_from_toml(
        std::path::Path::new("x.toml"),
        text,
        1,
        netconfig::public_key(&SECRET),
    )
    .expect("parses");
    assert_eq!(back, base_config());
    let (status, _) = alice.get("/api/network/chain/00/toml").await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Load version 1 as a draft on top of version 2: the revert removes the jupe.
    let v = alice
        .ok("/api/network/draft/start", json!({"from": old}))
        .await;
    assert_eq!(v["draft"]["base_version"], 2);
    let r = alice.review().await;
    assert_eq!(r["diff"]["changes"][0]["path"], "nick_jupes[Spam]", "{r}");
    // A draft with changes is not replaced without discard.
    let (status, _) = alice.post("/api/network/draft/start", json!({})).await;
    assert_eq!(status, StatusCode::CONFLICT);
    alice
        .ok("/api/network/draft/start", json!({"discard": true}))
        .await;
}
