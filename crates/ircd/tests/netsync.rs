//! `ircd network pull`, `push` and `edit` against a running hub's admin API: the first config is pushed with
//! `If-None-Match: *`, a pull writes `network.toml` and its base file, a push from the base applies and moves the
//! base on, a push from a base someone else has since replaced gets `412` and changes nothing, and an edit through
//! an editor applies (or, unchanged, does nothing).

#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::disallowed_types,
    clippy::disallowed_methods
)]

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::ops::Range;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use serde_json::Value;
use sha2::{Digest, Sha256};

const IRCD: &str = env!("CARGO_BIN_EXE_ircd");
const WAIT: Duration = Duration::from_secs(30);
const TOKEN: &str = "netsync-test-admin-token-0123456789";

/// Where the hub's ports come from: below the kernel's ephemeral range.
const PORTS: Range<u16> = 20000..32768;

/// A port free until this test process exits; lock files keep parallel tests off a port once claimed (as in
/// `upgrade.rs`).
fn free_port() -> u16 {
    static HELD: Mutex<Vec<File>> = Mutex::new(Vec::new());
    let dir = std::env::temp_dir().join("ircu3-test-ports");
    std::fs::create_dir_all(&dir).unwrap();
    let span = u32::from(PORTS.end - PORTS.start);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    let start = std::process::id().wrapping_mul(2_654_435_761) ^ nanos;
    for i in 0..span {
        let port = PORTS.start + u16::try_from(start.wrapping_add(i) % span).unwrap();
        let lock = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(format!("{port}.lock")))
            .unwrap();
        if lock.try_lock().is_ok() && TcpListener::bind(("127.0.0.1", port)).is_ok() {
            HELD.lock().unwrap().push(lock);
            return port;
        }
    }
    panic!("no free port in {PORTS:?}");
}

fn text(out: &[u8]) -> String {
    String::from_utf8_lossy(out).into_owned()
}

/// One hub with `network_admin_key` set, started from an unsigned `network.toml`; stopped on drop.
struct Hub {
    dir: PathBuf,
    admin: SocketAddr,
    child: Child,
}

impl Hub {
    fn start(test: &str) -> Hub {
        let dir = std::env::temp_dir().join(format!("ircd-netsync-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = CertificateParams::new(vec!["hub1".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        std::fs::write(dir.join("hub1.crt"), cert.pem()).unwrap();
        let key_path = dir.join("hub1.key");
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // The network admin key, kept in the hub's directory; each work directory gets a copy.
        let out = ircd(&dir, &["network", "keygen", "--out", "admin.key"], &[]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let public = text(&out.stdout)
            .trim()
            .strip_prefix("public ")
            .unwrap()
            .to_string();

        let mesh = free_port();
        let admin = SocketAddr::from(([127, 0, 0, 1], free_port()));
        std::fs::write(
            dir.join("network.toml"),
            format!(
                "[network]\nname = \"testnet\"\ncasemapping = \"rfc1459\"\n\n[[member]]\nname = \"hub1\"\nid = 1\n\
                 role = \"hub\"\naddress = \"127.0.0.1:{mesh}\"\ncert_sha256 = \"{}\"\n",
                hex::encode(Sha256::digest(cert.der().as_ref()))
            ),
        )
        .unwrap();
        let config = dir.join("hub1.toml");
        std::fs::write(
            &config,
            format!(
                r#"server_name = "hub1"
server_id = 1
network_config = "{dir}/network.toml"
mesh_listen = "127.0.0.1:{mesh}"
admin_listen = "{admin}"
admin_token = "{TOKEN}"
network_admin_key = "{public}"
cert = "{dir}/hub1.crt"
key = "{dir}/hub1.key"
client_listen_plain = "127.0.0.1:{plain}"
heartbeat_interval_ms = 200
reachability_timeout_ms = 2000
join_grace_ms = 300

[lookup]
dns = false
ident = false
"#,
                dir = dir.display(),
                plain = free_port(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        let log = File::create(dir.join("hub1.log")).unwrap();
        let child = Command::new(IRCD)
            .arg("--config")
            .arg(&config)
            .env("RUST_LOG", "info")
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let hub = Hub { dir, admin, child };
        hub.until("ready", || {
            hub.get("/state").is_some_and(|(_, s)| s["ready"] == true)
        });
        hub
    }

    fn url(&self) -> String {
        format!("http://{}", self.admin)
    }

    /// The status and JSON body of `GET <path>` with the admin token, if the hub answers.
    fn get(&self, path: &str) -> Option<(u16, Value)> {
        let mut s = TcpStream::connect_timeout(&self.admin, Duration::from_secs(2)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        write!(
            s,
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nConnection: close\r\n\r\n"
        )
        .ok()?;
        let mut resp = String::new();
        s.read_to_string(&mut resp).ok()?;
        let (head, body) = resp.split_once("\r\n\r\n")?;
        let code = head.split(' ').nth(1)?.parse().ok()?;
        Some((code, serde_json::from_str(body).ok()?))
    }

    /// `GET /network-config`'s answer; panics without a config.
    fn running(&self) -> Value {
        match self.get("/network-config") {
            Some((200, v)) => v,
            other => panic!("no running config: {other:?}\n{}", self.tail()),
        }
    }

    fn head(&self) -> String {
        self.running()["head"].as_str().unwrap().to_string()
    }

    fn until(&self, what: &str, check: impl Fn() -> bool) {
        let deadline = Instant::now() + WAIT;
        while !check() {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {what}\n{}",
                self.tail()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn tail(&self) -> String {
        let log = std::fs::read_to_string(self.dir.join("hub1.log")).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        lines[lines.len().saturating_sub(60)..].join("\n")
    }

    /// A fresh work directory holding a copy of the admin key, a token file and the hub's `network.toml`.
    fn work_dir(&self, name: &str) -> PathBuf {
        let dir = self.dir.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("admin.key");
        std::fs::copy(self.dir.join("admin.key"), &key).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(dir.join("token"), format!("{TOKEN}\n")).unwrap();
        std::fs::copy(self.dir.join("network.toml"), dir.join("network.toml")).unwrap();
        dir
    }

    /// Runs `ircd network <args>` in `dir` against this hub, the token from `dir/token`.
    fn network(&self, dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
        let url = self.url();
        let mut all = vec!["network", args[0], "--url", &url, "--token-file", "token"];
        all.extend_from_slice(&args[1..]);
        let out = ircd(dir, &all, env);
        let shown = format!("{}{}", text(&out.stdout), text(&out.stderr));
        assert!(!shown.contains(TOKEN), "the token was printed:\n{shown}");
        out
    }

    /// Posts the first signed config, from the hub's own `network.toml`.
    fn bootstrap(&self) {
        let dir = self.work_dir("first");
        let out = self.network(&dir, &["push", "--fetch", "--yes"], &[]);
        assert!(
            out.status.success(),
            "{}\n{}\n{}",
            text(&out.stdout),
            text(&out.stderr),
            self.tail()
        );
        let stdout = text(&out.stdout);
        assert!(
            stdout.contains("applied: the member serves version"),
            "{stdout}"
        );
        assert!(
            !dir.join("network.base.json").exists(),
            "no base file was asked for"
        );
        self.running();
    }
}

impl Drop for Hub {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if !std::thread::panicking() {
            let _ = std::fs::remove_dir_all(&self.dir);
        } else {
            eprintln!("logs kept in {}", self.dir.display());
        }
    }
}

/// Runs `ircd <args>` in `dir`, with none of the user's admin or editor settings.
fn ircd(dir: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    ircd_answering(dir, args, env, "")
}

/// [`ircd`] with `answers` on stdin.
fn ircd_answering(dir: &Path, args: &[&str], env: &[(&str, &str)], answers: &str) -> Output {
    let mut cmd = Command::new(IRCD);
    cmd.args(args)
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for var in [
        "IRCU3_ADMIN_KEY",
        "IRCU3_ADMIN_URL",
        "IRCU3_ADMIN_TOKEN_FILE",
        "IRCU3_ADMIN_TOKEN",
        "VISUAL",
        "EDITOR",
    ] {
        cmd.env_remove(var);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().unwrap();
    // The answers fit in the pipe's buffer; a command that exits without reading them is not an error here.
    let _ = child.stdin.take().unwrap().write_all(answers.as_bytes());
    child.wait_with_output().unwrap()
}

/// An editor script at `dir/<name>`: on its first run it runs the shell command `before`; on its n-th run it
/// copies `files[n]` over the file it is given.
fn editor_script(dir: &Path, name: &str, before: &str, files: &[&Path]) -> PathBuf {
    let count = dir.join(format!("{name}.count"));
    let mut cases = String::new();
    for (i, f) in files.iter().enumerate() {
        cases.push_str(&format!("  {i}) cp '{}' \"$1\" ;;\n", f.display()));
    }
    let script = format!(
        "#!/bin/sh\nset -e\nn=$(cat '{c}' 2>/dev/null || echo 0)\necho $((n + 1)) > '{c}'\n\
         if [ \"$n\" = 0 ]; then {before}; fi\ncase $n in\n{cases}esac\n",
        c = count.display(),
    );
    let path = dir.join(name);
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// `text` with a `[jupe]` table juping `nick` appended.
fn with_jupe(text: &str, nick: &str) -> String {
    assert!(!text.contains("[jupe]"), "{text}");
    format!("{text}\n[jupe]\nnick = [\"{nick}\"]\n")
}

#[test]
fn pull_then_push_and_a_stale_push_changes_nothing() {
    let hub = Hub::start("push");
    hub.bootstrap();

    // Two admins pull the same running config.
    let a = hub.work_dir("a");
    let b = hub.work_dir("b");
    for dir in [&a, &b] {
        let out = hub.network(dir, &["pull"], &[]);
        assert!(out.status.success(), "{}", text(&out.stderr));
        let stdout = text(&out.stdout);
        assert!(
            stdout.starts_with("kept the previous ./network.toml"),
            "{stdout}"
        );
        assert!(
            stdout.contains("wrote ./network.toml and ./network.base.json"),
            "{stdout}"
        );
        let base: Value =
            serde_json::from_slice(&std::fs::read(dir.join("network.base.json")).unwrap()).unwrap();
        assert_eq!(base, hub.running());
        assert_eq!(
            std::fs::read_dir(dir.join("netconfig-history"))
                .unwrap()
                .count(),
            1,
            "the replaced file is kept"
        );
    }
    let base_head = hub.head();

    // The first push applies and moves its base on.
    let toml = std::fs::read_to_string(a.join("network.toml")).unwrap();
    std::fs::write(a.join("network.toml"), with_jupe(&toml, "Spammer")).unwrap();
    let out = hub.network(&a, &["push", "--yes"], &[]);
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert!(
        stdout.contains("+ nick_jupes"),
        "the diff is shown: {stdout}"
    );
    assert!(
        stdout.contains("applied: the member serves version"),
        "{stdout}"
    );
    let running = hub.running();
    assert_eq!(
        running["config"]["nick_jupes"],
        serde_json::json!(["Spammer"])
    );
    assert_ne!(running["head"], base_head.as_str());
    let base: Value =
        serde_json::from_slice(&std::fs::read(a.join("network.base.json")).unwrap()).unwrap();
    assert_eq!(
        base["head"], running["head"],
        "the base records the new config"
    );

    // The second was edited from the old base: refused, nothing changes, and both diffs are shown.
    let toml = std::fs::read_to_string(b.join("network.toml")).unwrap();
    std::fs::write(b.join("network.toml"), with_jupe(&toml, "Other")).unwrap();
    let out = hub.network(&b, &["push", "--yes"], &[]);
    let stdout = text(&out.stdout);
    assert!(!out.status.success(), "{stdout}");
    assert!(stdout.contains("(HTTP 412)"), "{stdout}");
    assert!(
        stdout.contains("--- changed on the network since ./network.base.json:"),
        "{stdout}"
    );
    assert!(stdout.contains("ircd network pull"), "{stdout}");
    assert!(
        text(&out.stderr).contains("nothing changed"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(hub.running(), running, "nothing changed");

    // Pulling again keeps the rejected file and brings the other admin's change.
    let out = hub.network(&b, &["pull"], &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        std::fs::read_to_string(b.join("network.toml"))
            .unwrap()
            .contains("Spammer")
    );

    // A dry run signs and keeps the signed file, but posts nothing.
    let out = hub.network(&b, &["push", "--dry-run"], &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("dry run: not posted"));
    assert_eq!(hub.running(), running);

    // Without --yes and without a terminal answer nothing is posted.
    let out = hub.network(&b, &["push"], &[]);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("not posted"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(hub.running(), running);
}

#[test]
fn edit_applies_what_the_editor_changed_and_nothing_without_a_change() {
    let hub = Hub::start("edit");
    hub.bootstrap();
    let dir = hub.work_dir("edit");
    let before = hub.running();

    // An editor that changes nothing.
    let out = hub.network(&dir, &["edit", "--yes"], &[("EDITOR", "true")]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("no change: nothing posted"));
    assert_eq!(hub.running(), before);

    // An editor that fails posts nothing.
    let out = hub.network(&dir, &["edit", "--yes"], &[("EDITOR", "false")]);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("nothing posted"),
        "{}",
        text(&out.stderr)
    );

    // An editor that adds a nick jupe; the token comes from the environment this time.
    let running_file = dir.join("running.json");
    std::fs::write(&running_file, before.to_string()).unwrap();
    let out = ircd(&dir, &["network", "export", "running.json"], &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let edited = dir.join("edited.toml");
    std::fs::write(&edited, with_jupe(&text(&out.stdout), "Spammer")).unwrap();
    let editor = dir.join("editor.sh");
    std::fs::write(
        &editor,
        format!("#!/bin/sh\ncp '{}' \"$1\"\n", edited.display()),
    )
    .unwrap();
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o755)).unwrap();
    let url = hub.url();
    let out = ircd(
        &dir,
        &["network", "edit", "--url", &url, "--yes"],
        &[
            ("VISUAL", editor.to_str().unwrap()),
            ("IRCU3_ADMIN_TOKEN", TOKEN),
        ],
    );
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert!(!stdout.contains(TOKEN) && !text(&out.stderr).contains(TOKEN));
    assert!(stdout.contains("+ nick_jupes"), "{stdout}");
    assert!(
        stdout.contains("applied: the member serves version"),
        "{stdout}"
    );
    let after = hub.running();
    assert_eq!(
        after["config"]["nick_jupes"],
        serde_json::json!(["Spammer"])
    );
    let chain = hub.get("/network-chain").unwrap().1;
    let last = &chain["chain"].as_array().unwrap().last().unwrap()["Signed"];
    assert_eq!(
        last["parent"], before["head"],
        "applied on top of the config it was edited from"
    );

    // A wrong token is refused and named, without being printed.
    std::fs::write(dir.join("token"), "wrong-token-0123456789\n").unwrap();
    let out = hub.network(&dir, &["pull"], &[]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("the admin token is missing or wrong"));
    assert!(!text(&out.stderr).contains("wrong-token"));
}

/// Another admin's push lands while the editor is open: the post gets `412`, nothing changes, and the reopened
/// editor redoes the edit on the new running config, which then applies. With `--yes` the edit is kept instead.
#[test]
fn edit_after_a_change_on_the_network_gets_412_and_reopens_the_editor() {
    let hub = Hub::start("edit412");
    hub.bootstrap();
    let url = hub.url();
    let mine = hub.work_dir("mine");
    let other = hub.work_dir("other");
    let out = hub.network(&other, &["pull"], &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let exported = std::fs::read_to_string(other.join("network.toml")).unwrap();
    std::fs::write(other.join("network.toml"), with_jupe(&exported, "Other")).unwrap();

    // The first editor session makes an edit while the other admin pushes theirs; the second redoes it on top.
    let first = mine.join("first.toml");
    std::fs::write(&first, with_jupe(&exported, "Mine")).unwrap();
    let second = mine.join("second.toml");
    std::fs::write(
        &second,
        format!("{exported}\n[jupe]\nnick = [\"Other\", \"Mine\"]\n"),
    )
    .unwrap();
    let push_other = format!(
        "(cd '{}' && '{IRCD}' network push --url {url} --token-file token --yes >/dev/null 2>&1)",
        other.display()
    );
    let editor = editor_script(&mine, "editor.sh", &push_other, &[&first, &second]);
    let out = ircd_answering(
        &mine,
        &["network", "edit", "--url", &url, "--token-file", "token"],
        &[("EDITOR", editor.to_str().unwrap())],
        "y\ny\ny\n",
    );
    let stdout = text(&out.stdout);
    assert!(out.status.success(), "{stdout}\n{}", text(&out.stderr));
    assert!(
        stdout.contains("changed while you edited (HTTP 412)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("--- changed on the network since you started"),
        "{stdout}"
    );
    assert!(
        stdout.contains("applied: the member serves version"),
        "{stdout}"
    );
    assert_eq!(
        hub.running()["config"]["nick_jupes"],
        serde_json::json!(["Other", "Mine"])
    );

    // With --yes there is no one to ask: the stale edit is kept and nothing changes.
    let out = hub.network(&other, &["pull"], &[]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let exported = std::fs::read_to_string(other.join("network.toml")).unwrap();
    assert!(exported.contains("\"Other\", \"Mine\""), "{exported}");
    std::fs::write(
        other.join("network.toml"),
        exported.replace("\"Other\", \"Mine\"", "\"Other\""),
    )
    .unwrap();
    let third = mine.join("third.toml");
    std::fs::write(
        &third,
        exported.replace("\"Other\", \"Mine\"", "\"Mine\", \"Third\""),
    )
    .unwrap();
    let editor = editor_script(&mine, "editor2.sh", &push_other, &[&third]);
    let out = hub.network(
        &mine,
        &["edit", "--yes"],
        &[("EDITOR", editor.to_str().unwrap())],
    );
    assert!(!out.status.success(), "{}", text(&out.stdout));
    assert!(
        text(&out.stdout).contains("(HTTP 412)"),
        "{}",
        text(&out.stdout)
    );
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("not posted; your edit is kept as ./netconfig-history/edit-"),
        "{stderr}"
    );
    assert_eq!(
        hub.running()["config"]["nick_jupes"],
        serde_json::json!(["Other"])
    );
}
