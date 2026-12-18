//! Self-signed per-server certificate generation and SHA-256 fingerprints.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, date_time_ymd};
use sha2::{Digest, Sha256};

/// Certificate validity period.
const VALIDITY: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// A self-signed certificate for one mesh member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberCert {
    /// PEM-encoded certificate.
    pub cert_pem: String,
    /// PEM-encoded PKCS#8 private key.
    pub key_pem: String,
    /// SHA-256 of the certificate DER, 64 lowercase hex digits.
    pub sha256_hex: String,
}

/// Generates a self-signed ECDSA P-256 certificate whose SAN is the DNS name
/// `name`, valid for 30 days from now.
///
/// # Panics
///
/// Panics if `name` is empty or is not a valid DNS name, or if key generation
/// fails.
pub fn generate_member_cert(name: &str) -> MemberCert {
    generate_member_cert_valid_for(name, VALIDITY)
}

/// Env var: a directory holding one stable certificate per member (`<name>.crt`, `<name>.key`).
/// Missing ones are generated (valid for 10 years) and written there, so fingerprints survive
/// `irc-up` restarts and a network config naming them (e.g. for a server outside Docker) stays
/// valid.
pub const CERT_DIR_ENV: &str = "IRCU3_CERT_DIR";
/// Validity of certificates kept in [`CERT_DIR_ENV`].
const STABLE_VALIDITY: Duration = Duration::from_secs(10 * 365 * 24 * 60 * 60);

/// `name`'s certificate: from `dir` when given (generated and stored there the first time), else
/// freshly generated.
pub fn member_cert(dir: Option<&std::path::Path>, name: &str) -> anyhow::Result<MemberCert> {
    let Some(dir) = dir else {
        return Ok(generate_member_cert(name));
    };
    let (crt, key) = (
        dir.join(format!("{name}.crt")),
        dir.join(format!("{name}.key")),
    );
    if crt.exists() && key.exists() {
        let cert_pem =
            std::fs::read_to_string(&crt).map_err(|e| anyhow::anyhow!("{}: {e}", crt.display()))?;
        let key_pem =
            std::fs::read_to_string(&key).map_err(|e| anyhow::anyhow!("{}: {e}", key.display()))?;
        let der = pem_body_der(&cert_pem)
            .ok_or_else(|| anyhow::anyhow!("{}: not a PEM certificate", crt.display()))?;
        return Ok(MemberCert {
            cert_pem,
            key_pem,
            sha256_hex: hex::encode(Sha256::digest(&der)),
        });
    }
    std::fs::create_dir_all(dir).map_err(|e| anyhow::anyhow!("{}: {e}", dir.display()))?;
    let cert = generate_member_cert_valid_for(name, STABLE_VALIDITY);
    std::fs::write(&crt, &cert.cert_pem).map_err(|e| anyhow::anyhow!("{}: {e}", crt.display()))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    use std::io::Write as _;
    options
        .open(&key)
        .and_then(|mut f| f.write_all(cert.key_pem.as_bytes()))
        .map_err(|e| anyhow::anyhow!("{}: {e}", key.display()))?;
    Ok(cert)
}

/// The DER bytes of the first PEM block in `pem`.
fn pem_body_der(pem: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let body: String = pem
        .lines()
        .skip_while(|l| !l.starts_with("-----BEGIN"))
        .skip(1)
        .take_while(|l| !l.starts_with("-----END"))
        .collect();
    base64::engine::general_purpose::STANDARD.decode(body).ok()
}

fn generate_member_cert_valid_for(name: &str, validity: Duration) -> MemberCert {
    assert!(!name.is_empty(), "member name must not be empty");
    let key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ECDSA P-256 key generation failed");
    let mut params = CertificateParams::new(vec![name.to_string()])
        .unwrap_or_else(|e| panic!("invalid member name {name:?} for certificate SAN: {e}"));
    params.distinguished_name.push(DnType::CommonName, name);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before the Unix epoch");
    params.not_before = date_time_ymd(1970, 1, 1) + Duration::from_secs(now.as_secs());
    params.not_after = params.not_before + validity;
    let cert = params
        .self_signed(&key)
        .unwrap_or_else(|e| panic!("self-signing certificate for {name:?} failed: {e}"));
    MemberCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        sha256_hex: hex::encode(Sha256::digest(cert.der().as_ref())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_dir_keeps_the_same_certificate() {
        let dir = std::env::temp_dir().join(format!("ircu3-certdir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let first = member_cert(Some(&dir), "hub1").expect("generate");
        let second = member_cert(Some(&dir), "hub1").expect("load");
        assert_eq!(first, second);
        assert_eq!(first.sha256_hex.len(), 64);
        assert_ne!(
            member_cert(Some(&dir), "hub2").expect("other").sha256_hex,
            first.sha256_hex
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("hub1.key"))
                .expect("key")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_ne!(
            member_cert(None, "hub1").expect("fresh").sha256_hex,
            first.sha256_hex
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn pem_to_der(pem: &str) -> Vec<u8> {
        // Minimal PEM decoder for the test: strip armour lines and base64-decode.
        let body: String = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<Vec<_>>()
            .concat();
        base64_decode(&body)
    }

    fn base64_decode(s: &str) -> Vec<u8> {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = Vec::new();
        let mut buf: u32 = 0;
        let mut bits = 0;
        for c in s.bytes().filter(|c| *c != b'=') {
            let v = ALPHABET
                .iter()
                .position(|a| *a == c)
                .expect("valid base64 character") as u32;
            buf = (buf << 6) | v;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((buf >> bits) as u8);
                buf &= (1 << bits) - 1;
            }
        }
        out
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn cert_fingerprint_matches_der_sha256() {
        let cert = generate_member_cert("hub1");
        let der = pem_to_der(&cert.cert_pem);
        assert!(!der.is_empty());
        assert_eq!(cert.sha256_hex, hex::encode(Sha256::digest(&der)));
    }

    #[test]
    fn fingerprint_is_64_lowercase_hex() {
        let cert = generate_member_cert("leaf1");
        assert_eq!(cert.sha256_hex.len(), 64);
        assert!(
            cert.sha256_hex
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
    }

    #[test]
    fn pem_armour_is_present() {
        let cert = generate_member_cert("hub2");
        assert!(cert.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(cert.key_pem.starts_with("-----BEGIN PRIVATE KEY-----"));
    }

    #[test]
    fn san_contains_member_name() {
        let cert = generate_member_cert("leaf7");
        let der = pem_to_der(&cert.cert_pem);
        // GeneralName dNSName is context tag [2] (0x82) followed by the length.
        let mut san = vec![0x82, 5];
        san.extend_from_slice(b"leaf7");
        assert!(contains(&der, &san));
    }

    #[test]
    fn cert_uses_ecdsa_p256() {
        let cert = generate_member_cert("hub3");
        let der = pem_to_der(&cert.cert_pem);
        // OID 1.2.840.10045.3.1.7 (prime256v1), DER-encoded.
        let p256_oid = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
        assert!(contains(&der, &p256_oid));
    }

    #[test]
    fn validity_is_30_days() {
        let cert = generate_member_cert("hub1");
        let der = pem_to_der(&cert.cert_pem);
        let (not_before, not_after) = validity_secs(&der);
        assert_eq!(not_after - not_before, 30 * 24 * 60 * 60);
    }

    #[test]
    fn two_generated_certs_differ() {
        let a = generate_member_cert("hub1");
        let b = generate_member_cert("hub1");
        assert_ne!(a.sha256_hex, b.sha256_hex);
        assert_ne!(a.key_pem, b.key_pem);
    }

    #[test]
    #[should_panic(expected = "member name must not be empty")]
    fn empty_name_panics() {
        let _ = generate_member_cert("");
    }

    /// Finds the first two UTCTime values (tag 0x17, 13 bytes `YYMMDDhhmmssZ`)
    /// in the DER — the validity period — and returns them as seconds since an
    /// arbitrary epoch so their difference is exact.
    fn validity_secs(der: &[u8]) -> (i64, i64) {
        let mut found = Vec::new();
        let mut i = 0;
        while i + 15 <= der.len() && found.len() < 2 {
            if der[i] == 0x17 && der[i + 1] == 13 && der[i + 14] == b'Z' {
                found.push(parse_utc_time(&der[i + 2..i + 14]));
                i += 15;
            } else {
                i += 1;
            }
        }
        assert_eq!(found.len(), 2, "validity UTCTimes not found");
        (found[0], found[1])
    }

    fn parse_utc_time(b: &[u8]) -> i64 {
        let n = |i: usize| i64::from(b[i] - b'0') * 10 + i64::from(b[i + 1] - b'0');
        let (y, m, d) = (2000 + n(0), n(2), n(4));
        // Days from civil (Howard Hinnant's algorithm).
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let days = era * 146_097 + doe;
        days * 86_400 + n(6) * 3600 + n(8) * 60 + n(10)
    }
}
