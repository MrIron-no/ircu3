use std::collections::BTreeSet;

use super::*;
use crate::certs::generate_member_cert;

#[test]
fn the_policy_backend_defaults_to_policyd() {
    assert_eq!(
        policy_backend_from(None).expect("unset"),
        PolicyBackend::Policyd
    );
    assert_eq!(
        policy_backend_from(Some(" ")).expect("blank"),
        PolicyBackend::Policyd
    );
    assert_eq!(
        policy_backend_from(Some("policyd")).expect("policyd"),
        PolicyBackend::Policyd
    );
    assert_eq!(
        policy_backend_from(Some(" cservice-api ")).expect("cservice-api"),
        PolicyBackend::CserviceApi
    );
    let err = policy_backend_from(Some("csapi")).expect_err("unknown");
    assert!(format!("{err:#}").contains(POLICY_ENV), "{err:#}");
}

#[test]
fn the_image_defaults_to_the_private_tag() {
    assert_eq!(image_from(None), "ircu3-csapi:test");
    assert_eq!(image_from(Some("")), "ircu3-csapi:test");
    assert_eq!(image_from(Some(" csapi:x ")), "csapi:x");
}

/// The members' `[policy]` points at the cservice-api container's IRC listener, its certificate pinned.
#[test]
fn the_policy_section_names_the_container() {
    let pin = "ab".repeat(32);
    assert_eq!(
        policy_section(&pin),
        PolicySection {
            endpoints: vec!["https://cservice-api:8443/irc".to_string()],
            server_cert_sha256: pin,
        }
    );
}

/// The accounts are policyd's (`alice`..`eve`, same passwords, `dave`'s TOTP secret, `eve` suspended), plus `opal`
/// (CService admin: the operator grant) and `frank` (a registered certificate, CERTONLY).
#[test]
fn the_seed_accounts_mirror_policyd() {
    let fp = "cd".repeat(32);
    let accounts = seed_accounts(&fp);
    let policyd = crate::policyd::test_accounts();
    for p in &policyd {
        let a = accounts
            .iter()
            .find(|a| a.name == p.name)
            .unwrap_or_else(|| panic!("{} missing", p.name));
        assert_eq!(a.password, p.password, "{}", p.name);
        assert_eq!(a.id, ID_OFFSET + p.id, "{}", p.name);
        assert_eq!(a.totp_secret, p.totp_secret, "{}", p.name);
        assert_eq!(a.flags & FLAG_SUSPENDED != 0, p.suspended, "{}", p.name);
        assert_eq!(
            a.flags & FLAG_TOTP != 0,
            p.totp_secret.is_some(),
            "{}",
            p.name
        );
        assert_eq!(a.cert_sha256, None, "{}", p.name);
        assert_eq!(a.admin_level, None, "{}", p.name);
    }
    let opal = accounts
        .iter()
        .find(|a| a.name == OPER_ACCOUNT.0)
        .expect("opal");
    assert_eq!(opal.password, OPER_ACCOUNT.1);
    assert_eq!(opal.admin_level, Some(OPER_ADMIN_LEVEL));
    let frank = accounts
        .iter()
        .find(|a| a.name == CERT_ACCOUNT.0)
        .expect("frank");
    assert_eq!(frank.password, CERT_ACCOUNT.1);
    assert_eq!(frank.cert_sha256.as_deref(), Some(fp.as_str()));
    assert_eq!(frank.flags, FLAG_CERT_ONLY);
    assert_eq!(accounts.len(), policyd.len() + 2);
    // Every name fits ircu3's ACCOUNTLEN and the ids are distinct.
    let ids: BTreeSet<u32> = accounts.iter().map(|a| a.id).collect();
    assert_eq!(ids.len(), accounts.len());
    assert!(
        accounts
            .iter()
            .all(|a| ircu3_irc::conn::valid_account(&a.name))
    );
}

#[test]
fn the_seed_sql_writes_gnuworld_rows() {
    let fp = "cd".repeat(32);
    let sql = seed_sql(&seed_accounts(&fp));
    assert!(
        sql.starts_with("BEGIN;\n") && sql.ends_with("COMMIT;\n"),
        "{sql}"
    );
    // GNUWorld's MD5 password: an 8-character salt, then md5(salt || password) in hex.
    assert!(
        sql.contains(
            "(101, 'alice', 'ircu3tst' || md5('ircu3tst' || 'alice-secret'), 1, 0, '', 0)"
        ),
        "{sql}"
    );
    assert!(
        sql.contains(&format!(
            "(104, 'dave', 'ircu3tst' || md5('ircu3tst' || 'dave-secret'), 1, {FLAG_TOTP}, '{}', 0)",
            crate::policyd::TEST_TOTP_SECRET
        )),
        "{sql}"
    );
    assert!(sql.contains(&format!("(105, 'eve', 'ircu3tst' || md5('ircu3tst' || 'eve-secret'), 1, {FLAG_SUSPENDED}, '', 0)")), "{sql}");
    assert!(
        sql.contains(&format!(
            "INSERT INTO users_fingerprints (user_id, fingerprint, added_ts, added_by) VALUES (107, '{fp}', 0, 'ircu3-harness');"
        )),
        "{sql}"
    );
    // opal: an admin level on channel `*`, and IP restrictions that let any address in (GNUWorld rejects an admin
    // without one).
    assert!(
        sql.contains("SELECT id, 106, 1000, 0 FROM channels WHERE name = '*';"),
        "{sql}"
    );
    assert!(
        sql.contains("(106, 0, 106, 1, '0.0.0.0/0', 0)")
            && sql.contains("(106, 0, 106, 1, '::/0', 0)"),
        "{sql}"
    );
    // The `users` trigger may already have added the lastseen rows.
    assert!(sql.contains("ON CONFLICT DO NOTHING;"), "{sql}");
}

#[test]
fn sql_literals_are_quoted() {
    assert_eq!(sql_literal("it's"), "'it''s'");
    assert_eq!(sql_literal(""), "''");
}

/// cservice-api's config: its database and Redis containers, the IRC listener on 8443 with mutual TLS, the members
/// as pins, the operator grant for `opal`'s admin level, the web API's extras off.
#[test]
fn the_config_wires_the_listener_pins_and_grants() {
    let pins = vec![
        ("hub1".to_string(), "11".repeat(32)),
        ("leaf1".to_string(), "22".repeat(32)),
    ];
    let cfg = config(&Pins::Static(pins));
    assert_eq!(cfg["database"]["host"], "csapi-db");
    assert_eq!(cfg["database"]["auto_migration"], true);
    assert_eq!(cfg["redis"]["host"], "csapi-redis");
    assert_eq!(cfg["service"]["mail"]["enabled"], false);
    assert_eq!(cfg["telemetry"]["enabled"], false);
    let irc = &cfg["irc"];
    assert_eq!(irc["listen"], ":8443");
    assert_eq!(irc["auth_mode"], "mtls");
    assert_eq!(
        irc["tls"]["cert_file"],
        "/etc/cservice-api/cservice-api.crt"
    );
    assert_eq!(irc["tls"]["key_file"], "/etc/cservice-api/cservice-api.key");
    assert_eq!(
        irc["member_pins"],
        serde_json::json!([
            {"name": "hub1", "cert_sha256": "11".repeat(32)},
            {"name": "leaf1", "cert_sha256": "22".repeat(32)},
        ])
    );
    assert_eq!(
        irc["oper_grants"],
        serde_json::json!([{"min_admin_level": OPER_ADMIN_LEVEL, "class": OPER_CLASS, "scope": "global"}])
    );
    // Every test client comes from the Docker host's one address: the per-IP throttle must not lock it.
    assert!(irc["throttle"]["ip_max_failures"].as_u64() >= Some(1000));
    assert!(irc.get("network_admin_key").is_none() && irc.get("network_chain").is_none());
}

/// In chain mode cservice-api gets the admin key and every member's `GET /network-chain` URL (by IP) with the chain
/// token, instead of static pins.
#[test]
fn the_chain_config_names_the_admin_key_and_the_members_chains() {
    let cfg = config(&Pins::Chain {
        admin_key: [0xab; 32],
        urls: vec![chain_url("172.18.0.3"), chain_url("172.18.0.4")],
    });
    let irc = &cfg["irc"];
    assert!(
        irc.get("member_pins").is_none(),
        "the two sources exclude each other"
    );
    assert_eq!(irc["network_admin_key"], "ab".repeat(32));
    assert_eq!(
        irc["network_chain"],
        serde_json::json!({
            "urls": ["http://172.18.0.3:8080/network-chain", "http://172.18.0.4:8080/network-chain"],
            "token": CHAIN_TOKEN,
            "refresh_seconds": CHAIN_REFRESH_SECONDS,
        })
    );
    assert_eq!(irc["auth_mode"], "mtls");
}

#[test]
fn the_pin_mode_defaults_to_the_chain() {
    assert_eq!(pin_mode_from(None).expect("unset"), PinMode::Chain);
    assert_eq!(pin_mode_from(Some(" ")).expect("blank"), PinMode::Chain);
    assert_eq!(pin_mode_from(Some("chain")).expect("chain"), PinMode::Chain);
    assert_eq!(
        pin_mode_from(Some("static")).expect("static"),
        PinMode::Static
    );
    assert!(pin_mode_from(Some("pinned")).is_err());
    // ircd takes 16-256 printable characters, and it is not the admin token.
    assert!((16..=256).contains(&CHAIN_TOKEN.len()));
    assert_ne!(CHAIN_TOKEN, crate::admin_auth::admin_token());
}

#[test]
fn the_config_entries_carry_the_config_and_certificate() {
    let cert = generate_member_cert(HOST);
    let entries = config_entries(
        &cert,
        &Pins::Static(vec![("hub1".to_string(), "11".repeat(32))]),
    )
    .expect("entries");
    let files: BTreeMap<&str, (&u32, &Vec<u8>)> = entries
        .iter()
        .filter_map(|e| match e {
            TarEntry::File { path, mode, data } => Some((path.as_str(), (mode, data))),
            TarEntry::Dir(_) => None,
        })
        .collect();
    assert_eq!(
        files.keys().copied().collect::<Vec<_>>(),
        vec!["config.yml", "cservice-api.crt", "cservice-api.key"]
    );
    assert_eq!(
        files["cservice-api.crt"].1,
        &cert.cert_pem.as_bytes().to_vec()
    );
    assert_eq!(*files["cservice-api.key"].0, 0o600);
    let cfg: serde_json::Value = serde_json::from_slice(files["config.yml"].1).expect("json");
    assert_eq!(cfg["irc"]["member_pins"][0]["name"], "hub1");
}

/// `frank`'s certificate is one per process: the seed and the tests' client use the same.
#[test]
fn the_cert_account_certificate_is_stable() {
    assert_eq!(cert_account_cert(), cert_account_cert());
    assert_eq!(cert_account_cert().sha256_hex.len(), 64);
}

/// The three containers: Postgres and Redis on the run's network under their aliases, cservice-api with its
/// config; nothing published.
#[test]
fn the_container_bodies() {
    let db = db_body("ircu3-x", "x");
    assert_eq!(db.image.as_deref(), Some(POSTGRES_IMAGE));
    let env = db.env.clone().expect("env");
    assert!(env.contains(&"POSTGRES_DB=cservice".to_string()), "{env:?}");
    assert_eq!(aliases(&db), vec![DB_HOST.to_string()]);
    let redis = redis_body("ircu3-x", "x");
    assert_eq!(redis.image.as_deref(), Some(REDIS_IMAGE));
    assert_eq!(aliases(&redis), vec![REDIS_HOST.to_string()]);
    let api = api_body("csapi:t", "ircu3-x", "x");
    assert_eq!(api.image.as_deref(), Some("csapi:t"));
    assert_eq!(
        api.cmd,
        Some(vec![
            "-config".to_string(),
            "/etc/cservice-api/config.yml".to_string()
        ])
    );
    assert_eq!(aliases(&api), vec![HOST.to_string()]);
    for b in [&db, &redis, &api] {
        assert_eq!(
            b.labels
                .as_ref()
                .and_then(|l| l.get("ircu3.run_id"))
                .map(String::as_str),
            Some("x")
        );
        let hc = b.host_config.as_ref().expect("host config");
        assert_eq!(hc.network_mode.as_deref(), Some("ircu3-x"));
        assert!(hc.port_bindings.is_none());
    }
}

fn aliases(b: &ContainerCreateBody) -> Vec<String> {
    b.networking_config
        .as_ref()
        .and_then(|n| n.endpoints_config.as_ref())
        .and_then(|e| e.get("ircu3-x"))
        .and_then(|e| e.aliases.clone())
        .unwrap_or_default()
}

/// A fake TLS IRC server requiring a client certificate: the client's SASL exchange with a certificate.
#[tokio::test]
async fn a_certificate_login_runs_the_sasl_exchange() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let server_cert = generate_member_cert("ircd");
    let client = cert_account_cert().clone();
    let acceptor = test_acceptor(&server_cert);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let want_fp = client.sha256_hex.clone();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("handshake");
        let fp = {
            use sha2::Digest as _;
            let der = tls.get_ref().1.peer_certificates().expect("client cert")[0].clone();
            hex::encode(sha2::Sha256::digest(der.as_ref()))
        };
        let (rd, mut wr) = tokio::io::split(tls);
        let mut rd = BufReader::new(rd).lines();
        let mut seen = Vec::new();
        while let Some(line) = rd.next_line().await.expect("read") {
            seen.push(line.clone());
            let reply: &[&str] = match line.as_str() {
                "CAP REQ :sasl" => &[":srv CAP * ACK :sasl"],
                "AUTHENTICATE EXTERNAL" => &["AUTHENTICATE +"],
                "AUTHENTICATE ZnJhbms=" => &[
                    ":srv 900 frank frank!frank@h frank :You are now logged in as frank",
                    ":srv 903 frank :SASL authentication successful",
                ],
                "CAP END" => &[":srv 001 frank :Welcome"],
                _ => &[],
            };
            for r in reply {
                wr.write_all(format!("{r}\r\n").as_bytes())
                    .await
                    .expect("write");
            }
            if line == "CAP END" {
                break;
            }
        }
        (fp, seen)
    });
    let login = sasl_with_cert(
        &addr,
        &client,
        "frank",
        "EXTERNAL",
        "frank",
        Duration::from_secs(10),
    )
    .await
    .expect("login");
    assert_eq!(login.outcome, "903");
    assert_eq!(login.account.as_deref(), Some("frank"));
    assert!(login.registered, "{login:?}");
    let (fp, seen) = server.await.expect("server");
    assert_eq!(fp, want_fp);
    assert_eq!(
        seen.iter()
            .filter(|l| !l.starts_with("NICK") && !l.starts_with("USER"))
            .cloned()
            .collect::<Vec<_>>(),
        vec![
            "CAP REQ :sasl",
            "AUTHENTICATE EXTERNAL",
            "AUTHENTICATE ZnJhbms=",
            "CAP END"
        ]
    );
    assert!(seen.contains(&"NICK frank".to_string()), "{seen:?}");
}

/// A refused login: the outcome is the failure numeric; an empty response is sent as `+`.
#[tokio::test]
async fn a_refused_certificate_login_reports_904() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let server_cert = generate_member_cert("ircd");
    let acceptor = test_acceptor(&server_cert);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(tcp).await.expect("handshake");
        let (rd, mut wr) = tokio::io::split(tls);
        let mut rd = BufReader::new(rd).lines();
        let mut seen = Vec::new();
        while let Some(line) = rd.next_line().await.expect("read") {
            seen.push(line.clone());
            let reply: &[&str] = match line.as_str() {
                "CAP REQ :sasl" => &[":srv CAP * ACK :sasl"],
                "AUTHENTICATE PLAIN" => &["AUTHENTICATE +"],
                "AUTHENTICATE +" => &[":srv 904 x :SASL authentication failed"],
                "CAP END" => &[":srv 001 x :Welcome"],
                _ => &[],
            };
            for r in reply {
                wr.write_all(format!("{r}\r\n").as_bytes())
                    .await
                    .expect("write");
            }
            if line == "CAP END" {
                break;
            }
        }
        seen
    });
    let login = sasl_with_cert(
        &addr,
        cert_account_cert(),
        "x",
        "PLAIN",
        "",
        Duration::from_secs(10),
    )
    .await
    .expect("login");
    assert_eq!(login.outcome, "904");
    assert_eq!(login.account, None);
    assert!(login.registered);
    assert!(
        server
            .await
            .expect("server")
            .contains(&"AUTHENTICATE +".to_string())
    );
}

fn test_acceptor(cert: &crate::certs::MemberCert) -> tokio_rustls::TlsAcceptor {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let chain = vec![CertificateDer::from_pem_slice(cert.cert_pem.as_bytes()).expect("cert")];
    let key = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes()).expect("key");
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = std::sync::Arc::new(AnyClientCert(provider.signature_verification_algorithms));
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .expect("server config");
    tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config))
}

/// Requires a client certificate, accepts any.
#[derive(Debug)]
struct AnyClientCert(rustls::crypto::WebPkiSupportedAlgorithms);

impl rustls::server::danger::ClientCertVerifier for AnyClientCert {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_schemes()
    }
}
