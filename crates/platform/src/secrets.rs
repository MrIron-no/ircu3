//! TLS traffic secrets kept per kTLS connection, and the TLS 1.3 key schedule steps a kTLS socket needs after the
//! handshake (RFC 8446 §7.1–7.3): the next application traffic secret on a KeyUpdate (`"traffic upd"`) and the
//! record protection key and IV of a secret (`"key"`, `"iv"`).
//!
//! rustls hands out the record keys of a finished handshake (`dangerous_extract_secrets`) but not the traffic
//! secrets they come from, and its `KernelConnection` (which can derive the next keys) cannot leave the process. The
//! secrets are captured through a per-connection [`KeyLog`] ([`SecretLog`]) instead, kept in [`TrafficSecrets`]
//! (serialisable, so a handover carries them to the next process) and wiped on drop.

use std::fmt;
use std::sync::Mutex;

use rustls::crypto::tls13::OkmBlock;
use rustls::{CipherSuite, KeyLog, ProtocolVersion, SupportedCipherSuite, Tls13CipherSuite};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

/// Wire value of TLS 1.2.
pub const TLS12: u16 = 0x0303;
/// Wire value of TLS 1.3.
pub const TLS13: u16 = 0x0304;

/// The traffic secrets of one kTLS connection, for rekeying (TLS 1.3 KeyUpdate) in this process or the next.
///
/// TLS 1.2 has no KeyUpdate: only the version and cipher suite are kept. The kernel holds the record keys and
/// sequence numbers of both versions; these secrets are only needed to derive the *next* keys. `Debug` does not show
/// them and dropping the value overwrites them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSecrets {
    /// Protocol version on the wire ([`TLS12`] or [`TLS13`]).
    version: u16,
    /// IANA cipher suite id.
    suite: u16,
    /// Current application traffic secret we encrypt with (TLS 1.3; empty for TLS 1.2).
    tx: Vec<u8>,
    /// Current application traffic secret the peer encrypts with (TLS 1.3; empty for TLS 1.2).
    rx: Vec<u8>,
    /// KeyUpdates applied to `tx` / `rx` since the handshake.
    #[serde(default)]
    tx_generation: u64,
    #[serde(default)]
    rx_generation: u64,
}

impl TrafficSecrets {
    /// Secrets of a TLS 1.2 connection (nothing to keep but the suite).
    pub fn tls12(suite: CipherSuite) -> TrafficSecrets {
        TrafficSecrets {
            version: TLS12,
            suite: u16::from(suite),
            tx: Vec::new(),
            rx: Vec::new(),
            tx_generation: 0,
            rx_generation: 0,
        }
    }

    /// Secrets of a TLS 1.3 connection: our (`tx`) and the peer's (`rx`) current application traffic secrets.
    pub fn tls13(suite: CipherSuite, tx: &[u8], rx: &[u8]) -> TrafficSecrets {
        TrafficSecrets {
            version: TLS13,
            suite: u16::from(suite),
            tx: tx.to_vec(),
            rx: rx.to_vec(),
            tx_generation: 0,
            rx_generation: 0,
        }
    }

    pub fn version(&self) -> ProtocolVersion {
        ProtocolVersion::from(self.version)
    }

    pub fn is_tls13(&self) -> bool {
        self.version == TLS13
    }

    pub fn cipher_suite(&self) -> CipherSuite {
        CipherSuite::from(self.suite)
    }

    /// KeyUpdates applied since the handshake: (ours, the peer's).
    pub fn generations(&self) -> (u64, u64) {
        (self.tx_generation, self.rx_generation)
    }

    /// The TLS 1.3 cipher suite, if this is a TLS 1.3 connection with a suite this build knows.
    fn tls13_suite(&self) -> Result<&'static Tls13CipherSuite, SecretError> {
        if !self.is_tls13() {
            return Err(SecretError::NotTls13);
        }
        tls13_suite(self.cipher_suite()).ok_or(SecretError::UnknownSuite(self.suite))
    }

    /// Moves our secret to the next generation and returns its record keys (we sent a KeyUpdate).
    pub(crate) fn next_tx(&mut self) -> Result<RecordKeys, SecretError> {
        let suite = self.tls13_suite()?;
        let next = next_secret(suite, &self.tx)?;
        let keys = record_keys(suite, &next)?;
        self.tx.zeroize();
        self.tx = next;
        self.tx_generation += 1;
        Ok(keys)
    }

    /// Moves the peer's secret to the next generation and returns its record keys (the peer sent a KeyUpdate).
    pub(crate) fn next_rx(&mut self) -> Result<RecordKeys, SecretError> {
        let suite = self.tls13_suite()?;
        let next = next_secret(suite, &self.rx)?;
        let keys = record_keys(suite, &next)?;
        self.rx.zeroize();
        self.rx = next;
        self.rx_generation += 1;
        Ok(keys)
    }

    /// Record keys of the current secrets: (ours, the peer's).
    #[cfg(test)]
    pub(crate) fn current_keys(&self) -> Result<(RecordKeys, RecordKeys), SecretError> {
        let suite = self.tls13_suite()?;
        Ok((record_keys(suite, &self.tx)?, record_keys(suite, &self.rx)?))
    }
}

impl fmt::Debug for TrafficSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrafficSecrets")
            .field("version", &self.version())
            .field("suite", &self.cipher_suite())
            .field("generations", &self.generations())
            .finish_non_exhaustive()
    }
}

impl Drop for TrafficSecrets {
    fn drop(&mut self) {
        self.tx.zeroize();
        self.rx.zeroize();
    }
}

/// Why a key schedule step failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretError {
    /// Only TLS 1.3 has KeyUpdate.
    NotTls13,
    /// A cipher suite this build does not know (a blob from another build).
    UnknownSuite(u16),
    /// The secret is missing or of the wrong length.
    BadSecret,
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretError::NotTls13 => write!(f, "key update outside TLS 1.3"),
            SecretError::UnknownSuite(id) => write!(f, "unknown TLS 1.3 cipher suite {id:#06x}"),
            SecretError::BadSecret => write!(f, "traffic secret missing or malformed"),
        }
    }
}

impl std::error::Error for SecretError {}

/// The record protection key and IV of one traffic secret. Wiped on drop.
pub(crate) struct RecordKeys {
    pub(crate) key: Vec<u8>,
    pub(crate) iv: [u8; 12],
}

impl Drop for RecordKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
    }
}

/// The TLS 1.3 suite with IANA id `suite` among the suites this build provides.
pub(crate) fn tls13_suite(suite: CipherSuite) -> Option<&'static Tls13CipherSuite> {
    rustls::crypto::aws_lc_rs::ALL_CIPHER_SUITES
        .iter()
        .find_map(|s| match s {
            SupportedCipherSuite::Tls13(t) if t.common.suite == suite => Some(*t),
            _ => None,
        })
}

/// HKDF-Expand-Label(secret, label, "", len) (RFC 8446 §7.1).
fn expand_label(
    suite: &Tls13CipherSuite,
    secret: &[u8],
    label: &[u8],
    len: usize,
) -> Result<Vec<u8>, SecretError> {
    if secret.len() != suite.common.hash_provider.output_len() {
        return Err(SecretError::BadSecret);
    }
    let out_len = u16::try_from(len).map_err(|_| SecretError::BadSecret)?;
    let label_len = u8::try_from(6 + label.len()).map_err(|_| SecretError::BadSecret)?;
    let expander = suite.hkdf_provider.expander_for_okm(&OkmBlock::new(secret));
    let mut out = vec![0u8; len];
    expander
        .expand_slice(
            &[
                &out_len.to_be_bytes(),
                &[label_len],
                b"tls13 ",
                label,
                &[0u8],
            ],
            &mut out,
        )
        .map_err(|_| SecretError::BadSecret)?;
    Ok(out)
}

/// application_traffic_secret_N+1 = HKDF-Expand-Label(application_traffic_secret_N, "traffic upd", "", Hash.length).
fn next_secret(suite: &Tls13CipherSuite, secret: &[u8]) -> Result<Vec<u8>, SecretError> {
    expand_label(
        suite,
        secret,
        b"traffic upd",
        suite.common.hash_provider.output_len(),
    )
}

/// The record key and IV of `secret` (RFC 8446 §7.3).
fn record_keys(suite: &Tls13CipherSuite, secret: &[u8]) -> Result<RecordKeys, SecretError> {
    let key = expand_label(suite, secret, b"key", suite.aead_alg.key_len())?;
    let mut iv_vec = expand_label(suite, secret, b"iv", 12)?;
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);
    iv_vec.zeroize();
    Ok(RecordKeys { key, iv })
}

/// Captures one connection's TLS 1.3 application traffic secrets as rustls derives them. Install a fresh one per
/// connection (in a clone of the config), then [`SecretLog::take`] after the handshake.
#[derive(Default)]
pub(crate) struct SecretLog(Mutex<Captured>);

#[derive(Default)]
struct Captured {
    client: Vec<u8>,
    server: Vec<u8>,
}

impl Drop for Captured {
    fn drop(&mut self) {
        self.client.zeroize();
        self.server.zeroize();
    }
}

impl fmt::Debug for SecretLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretLog")
    }
}

const CLIENT_TRAFFIC: &str = "CLIENT_TRAFFIC_SECRET_0";
const SERVER_TRAFFIC: &str = "SERVER_TRAFFIC_SECRET_0";

impl KeyLog for SecretLog {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        let mut c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let slot = match label {
            CLIENT_TRAFFIC => &mut c.client,
            SERVER_TRAFFIC => &mut c.server,
            _ => return,
        };
        slot.zeroize();
        *slot = secret.to_vec();
    }

    fn will_log(&self, label: &str) -> bool {
        matches!(label, CLIENT_TRAFFIC | SERVER_TRAFFIC)
    }
}

impl SecretLog {
    /// The connection's secrets: (client's, server's); `None` unless both were logged (TLS 1.2 logs neither).
    pub(crate) fn take(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let mut c = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if c.client.is_empty() || c.server.is_empty() {
            return None;
        }
        Some((std::mem::take(&mut c.client), std::mem::take(&mut c.server)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use rustls::{
        ClientConfig, ClientConnection, ConnectionTrafficSecrets, ServerConfig, ServerConnection,
    };

    use super::*;

    /// A self-signed certificate for `localhost`: (chain, key).
    pub(crate) fn test_cert() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("rcgen");
        let key = PrivateKeyDer::try_from(ck.signing_key.serialize_der()).expect("pkcs8");
        (vec![ck.cert.der().clone()], key)
    }

    /// Server and client configs for `localhost` speaking `versions` with `suites` (all when empty).
    pub(crate) fn test_configs(
        versions: &[&'static rustls::SupportedProtocolVersion],
        suites: &[SupportedCipherSuite],
    ) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if !suites.is_empty() {
            provider.cipher_suites = suites.to_vec();
        }
        let provider = Arc::new(provider);
        let (chain, key) = test_cert();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(chain[0].clone()).expect("root");
        let mut server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("server config");
        server.send_tls13_tickets = 0;
        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        (Arc::new(server), Arc::new(client))
    }

    /// Runs a handshake in memory.
    fn handshake(server: &mut ServerConnection, client: &mut ClientConnection) {
        for _ in 0..20 {
            let mut buf = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut buf).expect("client write");
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                server.read_tls(&mut rd).expect("server read");
            }
            server.process_new_packets().expect("server process");
            let mut buf = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut buf).expect("server write");
            }
            let mut rd = &buf[..];
            while !rd.is_empty() {
                client.read_tls(&mut rd).expect("client read");
            }
            client.process_new_packets().expect("client process");
            if !server.is_handshaking() && !client.is_handshaking() {
                return;
            }
        }
        panic!("handshake did not finish");
    }

    fn key_iv(s: &ConnectionTrafficSecrets) -> (Vec<u8>, Vec<u8>) {
        match s {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv }
            | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
            | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => {
                (key.as_ref().to_vec(), iv.as_ref().to_vec())
            }
            _ => panic!("unexpected secrets"),
        }
    }

    /// Connections with secret extraction and a [`SecretLog`] each: (server, client, server log, client log).
    fn connected(
        suite: SupportedCipherSuite,
    ) -> (
        ServerConnection,
        ClientConnection,
        Arc<SecretLog>,
        Arc<SecretLog>,
    ) {
        let (s, c) = test_configs(&[&rustls::version::TLS13], &[suite]);
        let (mut s, mut c) = ((*s).clone(), (*c).clone());
        let (slog, clog) = (
            Arc::new(SecretLog::default()),
            Arc::new(SecretLog::default()),
        );
        s.enable_secret_extraction = true;
        c.enable_secret_extraction = true;
        s.key_log = slog.clone();
        c.key_log = clog.clone();
        let mut server = ServerConnection::new(Arc::new(s)).expect("server");
        let mut client = ClientConnection::new(
            Arc::new(c),
            ServerName::try_from("localhost").expect("name"),
        )
        .expect("client");
        handshake(&mut server, &mut client);
        (server, client, slog, clog)
    }

    fn suites() -> Vec<SupportedCipherSuite> {
        use rustls::crypto::aws_lc_rs::cipher_suite as cs;
        vec![
            cs::TLS13_AES_128_GCM_SHA256,
            cs::TLS13_AES_256_GCM_SHA384,
            cs::TLS13_CHACHA20_POLY1305_SHA256,
        ]
    }

    #[test]
    fn captured_secrets_give_the_keys_rustls_uses() {
        for suite in suites() {
            let (server, _client, slog, _) = connected(suite);
            let (client_secret, server_secret) = slog.take().expect("both secrets logged");
            #[allow(deprecated)]
            let extracted = server.dangerous_extract_secrets().expect("extract");
            let secrets = TrafficSecrets::tls13(suite.suite(), &server_secret, &client_secret);
            let (tx, rx) = secrets.current_keys().expect("keys");
            assert_eq!(
                key_iv(&extracted.tx.1),
                (tx.key.clone(), tx.iv.to_vec()),
                "{suite:?} tx"
            );
            assert_eq!(
                key_iv(&extracted.rx.1),
                (rx.key.clone(), rx.iv.to_vec()),
                "{suite:?} rx"
            );
        }
    }

    #[test]
    fn next_generation_matches_a_rustls_key_update() {
        for suite in suites() {
            let (_server, mut client, _, clog) = connected(suite);
            let (client_secret, server_secret) = clog.take().expect("both secrets logged");
            // The client rekeys its sending direction (a KeyUpdate it would send).
            client.refresh_traffic_keys().expect("refresh");
            let mut sink = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut sink).expect("write");
            }
            #[allow(deprecated)]
            let extracted = client.dangerous_extract_secrets().expect("extract");
            let mut ours = TrafficSecrets::tls13(suite.suite(), &client_secret, &server_secret);
            let tx = ours.next_tx().expect("next tx");
            assert_eq!(
                key_iv(&extracted.tx.1),
                (tx.key.clone(), tx.iv.to_vec()),
                "{suite:?}"
            );
            assert_eq!(extracted.tx.0, 0, "sequence restarts after an update");
            assert_eq!(ours.generations(), (1, 0));
            // The server's view of the same update: its receive direction moves on.
            let mut theirs = TrafficSecrets::tls13(suite.suite(), &server_secret, &client_secret);
            let rx = theirs.next_rx().expect("next rx");
            assert_eq!((rx.key.clone(), rx.iv), (tx.key.clone(), tx.iv));
        }
    }

    #[test]
    fn secrets_survive_serialisation_and_hide_from_debug() {
        let mut s = TrafficSecrets::tls13(
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            &[171; 32],
            &[205; 32],
        );
        s.next_rx().expect("rekey");
        let blob = rmp_serde::to_vec_named(&s).expect("encode");
        let back: TrafficSecrets = rmp_serde::from_slice(&blob).expect("decode");
        assert_eq!(back, s);
        assert_eq!(back.generations(), (0, 1));
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("171") && !dbg.contains("tx:"), "{dbg}");
        assert!(dbg.contains("TLS13_CHACHA20_POLY1305_SHA256"), "{dbg}");
    }

    #[test]
    fn tls12_and_unknown_suites_cannot_rekey() {
        let mut t12 = TrafficSecrets::tls12(CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);
        assert_eq!(t12.next_rx().err(), Some(SecretError::NotTls13));
        let mut odd = TrafficSecrets::tls13(CipherSuite::from(0x13ff), &[1; 32], &[1; 32]);
        assert_eq!(odd.next_tx().err(), Some(SecretError::UnknownSuite(0x13ff)));
        let mut short =
            TrafficSecrets::tls13(CipherSuite::TLS13_AES_128_GCM_SHA256, &[1; 5], &[1; 32]);
        assert_eq!(short.next_tx().err(), Some(SecretError::BadSecret));
    }

    #[test]
    fn tls12_logs_no_traffic_secrets() {
        use rustls::crypto::aws_lc_rs::cipher_suite as cs;
        let (s, c) = test_configs(
            &[&rustls::version::TLS12],
            &[cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
        );
        let (mut s, c) = ((*s).clone(), c);
        let log = Arc::new(SecretLog::default());
        s.key_log = log.clone();
        let mut server = ServerConnection::new(Arc::new(s)).expect("server");
        let mut client = ClientConnection::new(c, ServerName::try_from("localhost").expect("name"))
            .expect("client");
        handshake(&mut server, &mut client);
        assert!(log.take().is_none());
    }
}
