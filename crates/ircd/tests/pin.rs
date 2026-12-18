//! `ircd pin <cert.pem>` prints a certificate's two pins, labelled: `cert_sha256` (the SHA-256 of the certificate) and
//! `key_sha256` (of its public key, SubjectPublicKeyInfo DER, the same for every certificate of one key).

#![allow(
    clippy::unwrap_used,
    clippy::disallowed_types,
    clippy::disallowed_methods
)]

use std::process::Command;

use rcgen::{CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256};
use sha2::{Digest, Sha256};

const IRCD: &str = env!("CARGO_BIN_EXE_ircd");

fn pin(path: &std::path::Path) -> std::process::Output {
    Command::new(IRCD).arg("pin").arg(path).output().unwrap()
}

#[test]
fn pin_prints_both_pins_and_the_key_pin_survives_a_renewal() {
    let dir = std::env::temp_dir().join(format!("ircd-pin-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let want = hex::encode(Sha256::digest(
        rcgen::PublicKeyData::subject_public_key_info(&key),
    ));
    for (i, cn) in ["first", "renewed"].iter().enumerate() {
        let mut params = CertificateParams::new(vec!["hub1".to_string()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, *cn);
        let path = dir.join(format!("hub1-{i}.crt"));
        let cert = params.self_signed(&key).unwrap();
        std::fs::write(&path, cert.pem()).unwrap();
        let out = pin(&path);
        assert!(out.status.success(), "{out:?}");
        let cert_pin = hex::encode(Sha256::digest(cert.der()));
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("cert_sha256 {cert_pin}\nkey_sha256 {want}\n")
        );
    }
    let missing = pin(&dir.join("missing.crt"));
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing.crt"));
    let _ = std::fs::remove_dir_all(&dir);
}
