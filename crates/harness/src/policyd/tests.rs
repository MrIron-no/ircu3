use super::*;
use crate::certs::generate_member_cert;

/// RFC 6238 appendix B (SHA-1 secret `12345678901234567890`), the low six digits.
#[test]
fn totp_matches_the_rfc_vectors() {
    let secret = data_encoding::BASE32_NOPAD.encode(b"12345678901234567890");
    for (unix, code) in [
        (59u64, 287_082u32),
        (1_111_111_109, 81_804),
        (1_234_567_890, 5_924),
        (2_000_000_000, 279_037),
    ] {
        assert_eq!(totp(&secret, unix / 30), Some(code), "{unix}");
        assert!(totp_ok(&secret, &format!("{code:06}"), unix));
    }
    // One step of drift either way; not two.
    let code = format!("{:06}", totp(&secret, 100).expect("code"));
    assert!(totp_ok(&secret, &code, 99 * 30));
    assert!(totp_ok(&secret, &code, 101 * 30));
    assert!(!totp_ok(&secret, &code, 102 * 30));
    assert!(!totp_ok(&secret, "12345", 0));
    assert!(!totp_ok(&secret, "abcdef", 0));
    assert_eq!(totp("not base32!", 1), None);
}

fn request(mechanism: &str, data: &str, cert: Option<&str>) -> SaslRequest {
    SaslRequest {
        v: 1,
        request_id: "hub1-1-1".into(),
        server: "hub1".into(),
        conn: ConnInfo {
            ip: "192.0.2.1".into(),
            tls: cert.map(|c| TlsInfo {
                cert_sha256: Some(c.into()),
            }),
        },
        user: UserInfo {
            nick: "nick".into(),
        },
        sasl: SaslStep {
            mechanism: mechanism.into(),
            step: 0,
            data: data.into(),
        },
    }
}

fn plain(authzid: &str, authcid: &str, password: &str) -> SaslRequest {
    request(
        "PLAIN",
        &BASE64.encode(format!("{authzid}\0{authcid}\0{password}")),
        None,
    )
}

fn allowed(d: &Decision) -> Option<(String, u64)> {
    (d.body["decision"] == "allow").then(|| {
        (
            d.body["set"]["account"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            d.body["set"]["account"]["id"].as_u64().unwrap_or_default(),
        )
    })
}

const NOW: u64 = 1_800_000_000;

#[test]
fn plain_logins_follow_gnuworld() {
    let accounts = test_accounts();
    let d = decide(&accounts, &plain("alice", "alice", "alice-secret"), NOW);
    assert_eq!(allowed(&d), Some(("alice".into(), 1)));
    // Case-insensitive name, canonical in the answer.
    let d = decide(&accounts, &plain("BOB", "BOB", "bob-secret"), NOW);
    assert_eq!(allowed(&d), Some(("bob".into(), 2)));
    for (req, why) in [
        (plain("alice", "alice", "wrong"), "wrong password"),
        (
            plain("", "alice", "alice-secret"),
            "empty authzid (GNUWorld)",
        ),
        (plain("x", "mallory", "x"), "unknown account"),
        (request("PLAIN", "!!!", None), "bad base64"),
        (request("SCRAM-SHA-256", "", None), "unknown mechanism"),
    ] {
        let d = decide(&accounts, &req, NOW);
        assert_eq!(d.body["decision"], "deny", "{why}");
        assert!(d.reason.is_some(), "{why}");
    }
}

/// GNUWorld's TOTP rule: the password's last space-separated token is the code.
#[test]
fn totp_accounts_need_the_code_after_the_password() {
    let accounts = test_accounts();
    let code = format!("{:06}", totp(TEST_TOTP_SECRET, NOW / 30).expect("code"));
    let d = decide(
        &accounts,
        &plain("dave", "dave", &format!("dave-secret {code}")),
        NOW,
    );
    assert_eq!(allowed(&d), Some(("dave".into(), 4)));
    let wrong = format!("{:06}", (code.parse::<u32>().expect("n") + 1) % 1_000_000);
    for password in [
        "dave-secret".to_string(),
        format!("dave-secret {wrong}"),
        format!("other {code}"),
        code.clone(),
    ] {
        let d = decide(&accounts, &plain("dave", "dave", &password), NOW);
        assert_eq!(d.body["decision"], "deny", "{password}");
    }
}

#[test]
fn a_suspended_account_is_denied() {
    let d = decide(&test_accounts(), &plain("eve", "eve", "eve-secret"), NOW);
    assert_eq!(d.body["decision"], "deny");
    assert_eq!(d.reason.as_deref(), Some("account suspended"));
}

#[test]
fn external_needs_the_accounts_certificate_and_a_username() {
    let mut accounts = test_accounts();
    let fp = "ab".repeat(32);
    accounts[2].cert_sha256 = Some(fp.to_uppercase());
    accounts[2].oper_class = Some("oper".into());
    let carol = BASE64.encode("carol");
    let d = decide(&accounts, &request("EXTERNAL", &carol, Some(&fp)), NOW);
    assert_eq!(allowed(&d), Some(("carol".into(), 3)));
    assert!(
        d.body["set"].get("oper").is_none(),
        "no grant with EXTERNAL"
    );
    for (req, why) in [
        (request("EXTERNAL", "", Some(&fp)), "no username"),
        (request("EXTERNAL", "+", Some(&fp)), "+ is empty"),
        (request("EXTERNAL", &carol, None), "no certificate"),
        (
            request("EXTERNAL", &carol, Some(&"cd".repeat(32))),
            "another certificate",
        ),
        (
            request("EXTERNAL", &BASE64.encode("alice"), Some(&fp)),
            "another account",
        ),
    ] {
        assert_eq!(
            decide(&accounts, &req, NOW).body["decision"],
            "deny",
            "{why}"
        );
    }
    // PLAIN to the same account carries the grant.
    let d = decide(&accounts, &plain("carol", "carol", "carol-secret"), NOW);
    assert_eq!(d.body["set"]["oper"]["class"], "oper");
}

#[test]
fn the_config_round_trips() {
    let cfg = PolicydConfig {
        listen: "0.0.0.0:8443".parse().expect("addr"),
        control_listen: Some("0.0.0.0:8444".parse().expect("addr")),
        cert: "/etc/ircu3/certs/policyd.crt".into(),
        key: "/etc/ircu3/certs/policyd.key".into(),
        base_path: BASE_PATH.into(),
        pins: vec!["ab".repeat(32)],
        account: test_accounts(),
    };
    let text = toml::to_string(&cfg).expect("toml");
    assert_eq!(toml::from_str::<PolicydConfig>(&text).expect("parse"), cfg);
    assert!(!format!("{:?}", cfg.account[0]).contains("alice-secret"));
}

struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn client(cert: &crate::certs::MemberCert) -> reqwest::Client {
    let identity =
        reqwest::Identity::from_pem(format!("{}{}", cert.cert_pem, cert.key_pem).as_bytes())
            .expect("identity");
    reqwest::Client::builder()
        .use_rustls_tls()
        .identity(identity)
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client")
}

/// End to end over mutual TLS: a pinned member is answered as cservice-api would; an unpinned caller fails the
/// handshake; the test control scripts failures and lists the requests.
#[tokio::test]
async fn policyd_serves_pinned_members_over_mutual_tls() {
    let dir = Dir(std::env::temp_dir().join(format!("policyd-test-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).expect("mkdir");
    let server = generate_member_cert("policyd");
    std::fs::write(dir.0.join("p.crt"), &server.cert_pem).expect("write");
    std::fs::write(dir.0.join("p.key"), &server.key_pem).expect("write");
    let member = generate_member_cert("hub1");
    let stranger = generate_member_cert("hub9");
    let cfg = PolicydConfig {
        listen: "127.0.0.1:0".parse().expect("addr"),
        control_listen: Some("127.0.0.1:0".parse().expect("addr")),
        cert: dir.0.join("p.crt"),
        key: dir.0.join("p.key"),
        base_path: BASE_PATH.into(),
        pins: vec![member.sha256_hex.clone()],
        account: test_accounts(),
    };
    let p = start(&cfg).await.expect("start");
    let base = format!("https://127.0.0.1:{}/irc/v1", p.addr.port());
    let control = format!("http://{}", p.control.expect("control"));
    let http = client(&member);
    let body = |user: &str, pw: &str| {
        json!({"v": 1, "request_id": "hub1-1-1", "server": "hub1", "conn": {"ip": "192.0.2.1"},
               "user": {"nick": user}, "sasl": {"mechanism": "PLAIN", "step": 0,
               "data": BASE64.encode(format!("{user}\0{user}\0{pw}"))}})
    };

    let info: serde_json::Value = http
        .get(format!("{base}/info"))
        .send()
        .await
        .expect("info")
        .json()
        .await
        .expect("json");
    assert_eq!(info["mechanisms"], json!(["PLAIN", "EXTERNAL"]));

    let r = http
        .post(format!("{base}/sasl"))
        .json(&body("alice", "alice-secret"))
        .send()
        .await
        .expect("sasl");
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = r.json().await.expect("json");
    assert_eq!(v["decision"], "allow");
    assert_eq!(v["set"]["account"], json!({"name": "alice", "id": 1}));

    // Account lookups: as configured, any case, a suspended account too; else 404.
    for (name, expected) in [
        ("bob", json!({"name": "bob", "id": 2})),
        ("CAROL", json!({"name": "carol", "id": 3})),
        ("eve", json!({"name": "eve", "id": 5})),
    ] {
        let r = http
            .get(format!("{base}/account/{name}"))
            .send()
            .await
            .expect("lookup");
        assert_eq!(r.status(), 200, "{name}");
        let v: serde_json::Value = r.json().await.expect("json");
        assert_eq!((v["v"].clone(), v["account"].clone()), (json!(1), expected));
    }
    let r = http
        .get(format!("{base}/account/mallory"))
        .send()
        .await
        .expect("lookup");
    assert_eq!(r.status(), 404);

    let r = http
        .post(format!("{base}/sasl"))
        .body("nope")
        .send()
        .await
        .expect("sasl");
    assert_eq!(r.status(), 400);
    assert_eq!(r.json::<serde_json::Value>().await.expect("json")["v"], 1);

    // Not pinned: no TLS session.
    assert!(
        client(&stranger)
            .get(format!("{base}/info"))
            .send()
            .await
            .is_err()
    );

    let plain_http = reqwest::Client::new();
    let r = plain_http
        .post(format!("{control}/_script"))
        .json(&json!({"status": 503, "times": 1}))
        .send()
        .await
        .expect("script");
    assert_eq!(r.status(), 204);
    let r = http
        .post(format!("{base}/sasl"))
        .json(&body("alice", "alice-secret"))
        .send()
        .await
        .expect("sasl");
    assert_eq!(r.status(), 503);
    let r = http
        .post(format!("{base}/sasl"))
        .json(&body("bob", "nope"))
        .send()
        .await
        .expect("sasl");
    assert_eq!(
        r.json::<serde_json::Value>().await.expect("json")["decision"],
        "deny"
    );

    let log: Vec<Logged> = plain_http
        .get(format!("{control}/_requests"))
        .send()
        .await
        .expect("requests")
        .json()
        .await
        .expect("json");
    let outcomes: Vec<&str> = log.iter().map(|l| l.outcome.as_str()).collect();
    assert_eq!(outcomes, ["allow", "error", "scripted", "deny"]);
    assert_eq!(log[0].caller.as_deref(), Some(member.sha256_hex.as_str()));
    assert_eq!(log[0].request_id, "hub1-1-1");
}
