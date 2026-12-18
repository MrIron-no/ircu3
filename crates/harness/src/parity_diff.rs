//! The ircu2 cross-check of (`just ircu2-diff`, bin `ircu2_diff`): the same scripted client session
//! against one ircu2 server and one ircu3 node, each server's output normalized, so `diff -u` of the two transcripts
//! shows every behavioural difference.
//!
//! - **Session** ([`SCRIPT`]): four clients (`alice` without capabilities, `bob` with ircu2's IRCv3 capabilities,
//!   `carol` registering `+i`, `op` the operator) through registration, user modes, channel life (modes, bans, keys,
//!   limits, invites, kicks, `+D`/`+d`, `+u`), messaging (`+m`/`+c`/`+C`, WALLCHOPS/WALLVOICES, CPRIVMSG/CNOTICE,
//!   SILENCE, `+R`, `+d`, AWAY), queries, error numerics, the commands ircu3 does not port, and the operator
//!   commands (OPER, PRIVS, GLINE, JUPE, OPMODE, CLEARMODE, WALLOPS/WALLUSERS, KILL). One server each, so the mesh's
//!   own behaviour (splits) is the scenario suite's (`crates/scenarios/tests/parity.rs`).
//! - **Steps**: a client's line, then `PING :sync<n>` from the same client; the step ends at the matching `PONG`
//!   (the server has handled the line) and 300 ms without a new line on any client (deliveries to the others). Neither
//!   server lags input: the ircu2 class is flood-exempt, the ircu3 node has the test network's `[flood]`.
//! - **Normalization** ([`Normalizer`]): server names, the server description, IPv4 addresses, ten-digit timestamps,
//!   and the texts that name a build, a date or an uptime (`002`, `003`, `004`'s version, `242`, `351`, `371`, `372`,
//!   `391`, WHOWAS's `312`, `317`'s times) are replaced by placeholders; `PING`/`PONG` lines are dropped.
//! - **ircu3 node** ([`render_single_node`]): the test topology's `hub1` alone, on loopback ports, with
//!   IRCu's head-in-sand defaults and IPcheck (the test network turns them off) and the connect/exit notices off
//!   (IRCu's default).

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, bail};
use tokio::time::Instant;

use crate::certs::generate_member_cert;
use crate::irc_client::IrcClient;
use crate::topology::Topology;

/// The session's clients, in transcript order: `(handle, registration lines)`.
pub const CLIENTS: [(&str, &[&str]); 4] = [
    ("alice", &["NICK alice", "USER alice 0 * :Alice A"]),
    (
        "bob",
        &[
            "CAP LS 302",
            "NICK bob",
            "USER bob 0 * :Bob B",
            // ircu2 main has no multi-prefix: asking for it would NAK the whole request there.
            "CAP REQ :extended-join away-notify account-notify invite-notify userhost-in-names echo-message \
             chghost",
            "CAP END",
        ],
    ),
    ("carol", &["NICK carol", "USER carol 8 * :Carol C"]),
    ("op", &["NICK op", "USER op 0 * :Oper O"]),
];

/// The scripted session after registration: `(client handle, line)`.
pub const SCRIPT: &[(&str, &str)] = &[
    // User modes.
    ("alice", "MODE alice"),
    ("alice", "MODE alice +w"),
    ("alice", "MODE alice -w"),
    ("alice", "MODE alice +x"),
    ("alice", "MODE alice +s"),
    ("alice", "MODE alice +k"),
    ("alice", "MODE alice +Q"),
    ("alice", "MODE alice"),
    ("alice", "MODE bob"),
    // Channel life.
    ("alice", "JOIN #parity"),
    ("bob", "JOIN #parity"),
    ("carol", "JOIN #parity"),
    ("alice", "MODE #parity"),
    ("alice", "MODE #parity +v bob"),
    ("alice", "MODE #parity +o carol"),
    ("alice", "MODE #parity -o carol"),
    ("alice", "MODE #parity +b *!*@banned.example"),
    ("alice", "MODE #parity +b"),
    ("alice", "MODE #parity -b *!*@banned.example"),
    ("alice", "MODE #parity +e *!*@x"),
    ("alice", "TOPIC #parity :parity topic"),
    ("bob", "TOPIC #parity"),
    ("carol", "TOPIC #parity :not allowed"),
    ("alice", "MODE #parity +t"),
    ("carol", "TOPIC #parity :not allowed"),
    ("alice", "PRIVMSG #parity :hello channel"),
    ("bob", "NOTICE #parity :a notice"),
    ("bob", "PRIVMSG alice :hello alice"),
    ("alice", "NOTICE bob :notice to bob"),
    ("alice", "MODE #parity +m"),
    ("carol", "PRIVMSG #parity :muted"),
    ("bob", "PRIVMSG #parity :voiced"),
    ("alice", "MODE #parity -m"),
    ("alice", "MODE #parity +c"),
    ("carol", "PRIVMSG #parity :\u{3}04red"),
    ("alice", "MODE #parity -c+C"),
    ("carol", "PRIVMSG #parity :\u{1}VERSION\u{1}"),
    ("carol", "PRIVMSG #parity :\u{1}ACTION waves\u{1}"),
    ("alice", "MODE #parity -C"),
    ("alice", "WALLCHOPS #parity :to ops"),
    ("alice", "NOTICE @#parity :at ops"),
    ("alice", "PRIVMSG @#parity :at ops"),
    ("alice", "WALLVOICES #parity :to voices"),
    ("bob", "CPRIVMSG carol #parity :whisper"),
    ("carol", "CPRIVMSG bob #parity :no voice"),
    ("bob", "CNOTICE alice #parity :cnotice"),
    ("alice", "KICK #parity carol :out"),
    ("carol", "JOIN #parity"),
    ("alice", "MODE #parity +i"),
    ("carol", "PART #parity :bye"),
    ("carol", "JOIN #parity"),
    ("alice", "INVITE carol #parity"),
    ("carol", "JOIN #parity"),
    ("alice", "MODE #parity -i+k sekrit"),
    ("carol", "PART #parity"),
    ("carol", "JOIN #parity"),
    ("carol", "JOIN #parity sekrit"),
    ("alice", "MODE #parity -k sekrit"),
    ("alice", "MODE #parity +l 3"),
    ("op", "JOIN #parity"),
    ("alice", "MODE #parity -l"),
    ("alice", "MODE #parity +b carol!*@*"),
    ("carol", "PART #parity"),
    ("carol", "JOIN #parity"),
    ("alice", "MODE #parity -b carol!*@*"),
    ("alice", "MODE #parity +D"),
    ("carol", "JOIN #parity"),
    ("alice", "NAMES #parity"),
    ("alice", "NAMES -D #parity"),
    ("alice", "MODE #parity -D"),
    ("alice", "MODE #parity"),
    ("carol", "PRIVMSG #parity :revealed"),
    ("alice", "MODE #parity"),
    ("alice", "MODE #parity +u"),
    ("carol", "PART #parity :hidden reason"),
    ("carol", "JOIN #parity"),
    ("alice", "MODE #parity -u+r"),
    ("alice", "MODE #parity -r+M"),
    ("carol", "PRIVMSG #parity :unregistered"),
    ("alice", "MODE #parity -M+Z"),
    ("alice", "MODE #parity -Z+R"),
    ("alice", "MODE #parity"),
    ("alice", "JOIN &local"),
    ("bob", "JOIN &local"),
    ("alice", "MODE &local +s"),
    // Receiver filters, SILENCE, AWAY.
    ("bob", "SILENCE +alice!*@*"),
    ("bob", "SILENCE"),
    ("alice", "PRIVMSG bob :silenced"),
    ("alice", "INVITE bob #parity"),
    ("bob", "SILENCE -alice!*@*"),
    ("bob", "SILENCE +10.0.0.0/8"),
    ("bob", "MODE bob +R"),
    ("alice", "PRIVMSG bob :unregistered"),
    ("alice", "NOTICE bob :unregistered"),
    ("bob", "MODE bob -R"),
    ("carol", "MODE carol +d"),
    ("alice", "PRIVMSG #parity :deaf carol misses this"),
    ("carol", "MODE carol -d"),
    ("bob", "AWAY :gone fishing"),
    ("alice", "PRIVMSG bob :are you there"),
    ("bob", "AWAY"),
    // Queries.
    ("alice", "WHOIS bob"),
    ("alice", "WHOIS carol carol"),
    ("alice", "WHOIS nobody"),
    ("alice", "WHO #parity"),
    ("alice", "WHO #parity %tcuhsnfdaor,42"),
    ("alice", "WHO carol"),
    ("alice", "USERHOST alice bob"),
    ("alice", "USERIP alice bob"),
    ("alice", "ISON alice bob nobody"),
    ("alice", "LIST"),
    ("alice", "LIST #parity"),
    ("alice", "NAMES"),
    ("alice", "LUSERS"),
    ("alice", "VERSION"),
    ("alice", "TIME"),
    ("alice", "ADMIN"),
    ("alice", "MOTD"),
    ("alice", "MAP"),
    ("alice", "LINKS"),
    ("alice", "STATS u"),
    ("alice", "STATS g"),
    ("alice", "STATS k"),
    ("alice", "TRACE"),
    ("alice", "WHOWAS nobody"),
    ("alice", "HELP"),
    ("alice", "GLINE"),
    ("alice", "GLINE *@bad.example"),
    // Nicks and errors.
    ("carol", "NICK carol2"),
    ("alice", "WHOWAS carol"),
    ("carol", "NICK carol"),
    ("alice", "NICK bob"),
    ("alice", "NICK 1bad"),
    ("alice", "FOOBAR"),
    ("alice", "JOIN"),
    ("alice", "JOIN nochannel"),
    ("alice", "MODE #nosuch"),
    ("alice", "PRIVMSG nosuchnick :x"),
    ("alice", "PRIVMSG"),
    ("alice", "PRIVMSG bob"),
    ("alice", "INVITE nobody #parity"),
    ("carol", "KICK #parity bob"),
    ("carol", "MODE #parity +o carol"),
    ("alice", "PART #nosuch"),
    ("alice", "USER again 0 * :x"),
    ("alice", "PASS late"),
    ("alice", "SERVER x 1 :y"),
    ("alice", "ERROR :x"),
    // Commands ircu3 does not port or leaves to services, as a user.
    ("alice", "SETTIME 1"),
    ("alice", "RPING x"),
    ("alice", "UPING x"),
    ("alice", "ASLL x"),
    ("alice", "DESYNCH :x"),
    ("alice", "HASH"),
    ("alice", "PROTO"),
    ("alice", "ACCOUNT x"),
    ("alice", "XQUERY x"),
    ("alice", "SLINE x"),
    // Operator.
    ("alice", "KILL bob :no"),
    ("alice", "OPMODE #parity +o alice"),
    ("op", "OPER admin wrong"),
    ("op", "OPER admin admin-secret"),
    ("op", "MODE op"),
    ("op", "PRIVS op"),
    ("alice", "WHOIS op"),
    ("op", "WHOIS alice"),
    ("op", "JOIN #parity"),
    ("op", "OPMODE #parity +o op"),
    ("op", "CLEARMODE #parity v"),
    ("op", "GLINE +*@bad.example * 3600 :bad hosts"),
    ("alice", "GLINE *@bad.example"),
    ("op", "GLINE"),
    ("op", "STATS g"),
    ("op", "GLINE -*@bad.example * 3600 :lifted"),
    ("op", "STATS g"),
    ("op", "GLINE +*@local.example 3600 :local"),
    ("op", "GLINE +*@local.example hub.test.net 3600 :local"),
    ("op", "JUPE +jupe.example * 3600 :juped"),
    ("op", "JUPE"),
    ("op", "JUPE -jupe.example *"),
    ("op", "WALLOPS :wallops text"),
    ("op", "WALLUSERS :wallusers text"),
    ("op", "SETTIME 1"),
    ("op", "UPING x"),
    ("op", "HASH"),
    ("op", "KILL carol :parity kill"),
    ("alice", "WHOWAS carol"),
    // Leaving.
    ("bob", "PART #parity :leaving"),
    ("alice", "QUIT :done"),
];

/// Time without a new line on any client that ends a step.
const QUIET: Duration = Duration::from_millis(300);
/// Budget of one step's `PONG` (ircu2's input lag included).
const STEP_TIMEOUT: Duration = Duration::from_secs(60);
/// Budget of a registration.
const REGISTER_TIMEOUT: Duration = Duration::from_secs(30);

/// Replaces what differs between two servers for reasons other than behaviour.
#[derive(Debug, Clone, Default)]
pub struct Normalizer {
    /// Literal replacements, applied first, longest first.
    literals: Vec<(String, String)>,
}

impl Normalizer {
    /// `server` (its real name) becomes `<server>`, `description` `<description>`.
    pub fn new(server: &str, description: &str) -> Self {
        let mut literals = vec![
            (server.to_string(), "<server>".to_string()),
            (description.to_string(), "<description>".to_string()),
        ];
        literals.retain(|(from, _)| !from.is_empty());
        literals.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
        Self { literals }
    }

    /// The normalized form of `line`; `None` for lines left out of the transcript (`PING`, `PONG`).
    pub fn line(&self, line: &str) -> Option<String> {
        let mut text = line.to_string();
        for (from, to) in &self.literals {
            text = text.replace(from.as_str(), to);
        }
        let text = replace_ipv4(&text);
        let mut words: Vec<String> = text.split(' ').map(str::to_string).collect();
        // The command's index: after the tags and the prefix.
        let mut cmd = 0;
        while words
            .get(cmd)
            .is_some_and(|w| w.starts_with('@') || w.starts_with(':'))
        {
            if words[cmd].starts_with('@') {
                words[cmd] = "@<tags>".to_string();
            }
            cmd += 1;
        }
        let command = words.get(cmd)?.clone();
        if command == "PING" || command == "PONG" {
            return None;
        }
        // Everything after the target of a numeric that names a build, a date or an idle time.
        let trailing = |words: &mut Vec<String>, from: usize, with: &str| {
            if words.len() > from {
                words.truncate(from);
                words.push(with.to_string());
            }
        };
        match command.as_str() {
            "002" | "003" | "242" | "371" | "372" | "391" => {
                trailing(&mut words, cmd + 2, ":<text>")
            }
            // WHOWAS's `312` ends with the logoff time (`:Sun Dec 13 15:05:53 2026`).
            "312"
                if words.get(cmd + 4).is_some_and(|w| {
                    ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
                        .contains(&w.trim_start_matches(':'))
                }) =>
            {
                trailing(&mut words, cmd + 4, ":<date>")
            }
            "351" => trailing(&mut words, cmd + 2, "<version>"),
            "004" => {
                if let Some(v) = words.get_mut(cmd + 3) {
                    *v = "<version>".to_string();
                }
            }
            "317" => {
                for i in [cmd + 3, cmd + 4] {
                    if let Some(w) = words.get_mut(i) {
                        *w = "<n>".to_string();
                    }
                }
            }
            _ => {}
        }
        Some(replace_timestamps(&words.join(" ")))
    }
}

/// `text` with every run of exactly ten digits (a Unix time) replaced by `<ts>`.
fn replace_timestamps(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut digits = String::new();
    let flush = |digits: &mut String, out: &mut String| {
        if digits.len() == 10 {
            out.push_str("<ts>");
        } else {
            out.push_str(digits);
        }
        digits.clear();
    };
    for c in text.chars() {
        if c.is_ascii_digit() {
            digits.push(c);
        } else {
            flush(&mut digits, &mut out);
            out.push(c);
        }
    }
    flush(&mut digits, &mut out);
    out
}

/// `text` with every dotted IPv4 address (four groups of 1-3 digits) replaced by `<ip>`.
fn replace_ipv4(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        let starts_word = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'.');
        if starts_word && let Some(len) = ipv4_len(&b[i..]) {
            out.push_str("<ip>");
            i += len;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8().max(1);
    }
    out
}

/// Length of the dotted IPv4 address `b` starts with, if it does and it is not followed by a word character.
fn ipv4_len(b: &[u8]) -> Option<usize> {
    let mut i = 0;
    for group in 0..4 {
        let digits = b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
        if digits == 0 || digits > 3 {
            return None;
        }
        i += digits;
        if group < 3 {
            if b.get(i) != Some(&b'.') {
                return None;
            }
            i += 1;
        }
    }
    let next = b.get(i);
    if next.is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'.') {
        return None;
    }
    Some(i)
}

/// The transcript of [`SCRIPT`] against the server at `addr`, normalized with [`Normalizer::new`]`(<the name its
/// 001 line carries>, description)`. Each step is headed `== <n> <client>> <line>`, then each client's lines
/// `<client>< <line>` in [`CLIENTS`] order.
pub async fn run_session(addr: &str, description: &str) -> anyhow::Result<Vec<String>> {
    let mut clients: BTreeMap<&str, IrcClient> = BTreeMap::new();
    let mut raw: Vec<(String, Vec<(usize, String)>)> = Vec::new();
    for (i, (handle, lines)) in CLIENTS.iter().enumerate() {
        let client = IrcClient::connect(addr, None, handle).await?;
        for l in *lines {
            client.send(l)?;
        }
        wait_for(&client, REGISTER_TIMEOUT, |l| {
            l.contains(" 376 ") || l.contains(" 422 ") || l.starts_with("ERROR")
        })
        .await
        .with_context(|| format!("registering {handle}"))?;
        clients.insert(handle, client);
        quiet(&clients).await;
        raw.push((
            format!("register {handle}: {}", lines.join(" / ")),
            take_all(&clients, i),
        ));
    }
    for (n, (handle, line)) in SCRIPT.iter().enumerate() {
        let client = clients
            .get(handle)
            .with_context(|| format!("no client {handle}"))?;
        if client.is_closed() {
            raw.push((format!("{handle}> {line} (closed)"), Vec::new()));
            continue;
        }
        client.send(line)?;
        let token = format!("sync{n}");
        client.send(&format!("PING :{token}"))?;
        let end = format!(" :{token}");
        let closing = line.starts_with("QUIT");
        if let Err(e) = wait_for(client, STEP_TIMEOUT, |l| {
            l.contains(" PONG ") && (l.ends_with(&end) || l.ends_with(&end[2..]))
        })
        .await
            && !closing
            && !client.is_closed()
        {
            return Err(e.context(format!("step {n}: {handle}> {line}")));
        }
        quiet(&clients).await;
        raw.push((
            format!("{handle}> {line}"),
            take_all(&clients, CLIENTS.len()),
        ));
    }
    // The server's name is the prefix of the first client's 001.
    let server = raw
        .iter()
        .flat_map(|(_, lines)| lines)
        .find_map(|(_, l)| {
            let mut w = l.split(' ');
            let prefix = w.next()?.strip_prefix(':')?;
            (w.next()? == "001").then(|| prefix.to_string())
        })
        .context("no 001")?;
    let norm = Normalizer::new(&server, description);
    let mut out = Vec::new();
    for (n, (head, lines)) in raw.iter().enumerate() {
        out.push(format!("== {n} {}", printable(head)));
        for (c, l) in lines {
            if let Some(l) = norm.line(l) {
                out.push(format!("{}< {}", CLIENTS[*c].0, printable(&l)));
            }
        }
    }
    for (_, c) in clients {
        c.close().await;
    }
    Ok(out)
}

/// `text` with control characters shown as `\x<hex>`.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control() {
                format!("\\x{:02x}", u32::from(c))
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Waits until `client` received a line satisfying `pred` (searching every line received so far).
async fn wait_for(
    client: &IrcClient,
    timeout: Duration,
    pred: impl Fn(&str) -> bool,
) -> anyhow::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if client.transcript().iter().any(|l| pred(l)) {
            return Ok(());
        }
        if client.is_closed() {
            bail!("closed: {:?}", client.closed_reason());
        }
        if Instant::now() > deadline {
            bail!(
                "timed out; last lines {:?}",
                client.transcript().iter().rev().take(5).collect::<Vec<_>>()
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until no client received a line for [`QUIET`].
async fn quiet(clients: &BTreeMap<&str, IrcClient>) {
    let count = || {
        clients
            .values()
            .map(|c| c.transcript().len())
            .sum::<usize>()
    };
    let mut last = count();
    let mut since = Instant::now();
    while since.elapsed() < QUIET {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let now = count();
        if now != last {
            last = now;
            since = Instant::now();
        }
    }
}

/// The new lines of every client (index into [`CLIENTS`]) up to `upto` clients, in [`CLIENTS`] order.
fn take_all(clients: &BTreeMap<&str, IrcClient>, upto: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for (i, (handle, _)) in CLIENTS.iter().enumerate().take(upto + 1) {
        if let Some(c) = clients.get(handle) {
            out.extend(c.take_lines().into_iter().map(|l| (i, l)));
        }
    }
    out
}

/// Loopback ports of the single ircu3 node.
#[derive(Debug, Clone, Copy)]
pub struct NodePorts {
    pub plain: u16,
    pub tls: u16,
    pub mesh: u16,
    pub admin: u16,
}

/// Writes `node.toml`, `network.toml` and the certificate of a single ircu3 node (the test topology's `hub1` alone)
/// into `dir`, listening on loopback `ports`, with IRCu's head-in-sand defaults and without the connect
/// and exit notices; `ircd --config <dir>/node.toml` runs it.
pub fn render_single_node(dir: &Path, ports: NodePorts) -> anyhow::Result<()> {
    let topology = Topology::custom(1, 0, 0)?;
    let name = "hub1";
    let cert = generate_member_cert(name);
    let certs = BTreeMap::from([(name.to_string(), cert.clone())]);
    let rendered = topology.render(&certs)?;
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let path = |file: &str| dir.join(file).display().to_string();
    let mut network: toml::Table = rendered.network_toml.parse().context("network.toml")?;
    for m in network
        .get_mut("member")
        .and_then(toml::Value::as_array_mut)
        .context("network.toml members")?
    {
        if let Some(t) = m.as_table_mut() {
            t.insert("address".into(), format!("127.0.0.1:{}", ports.mesh).into());
        }
    }
    let node_text = rendered.node_tomls.get(name).context("hub1's node.toml")?;
    let mut node: toml::Table = node_text.parse().context("node.toml")?;
    let listen = |port: u16| toml::Value::from(format!("127.0.0.1:{port}"));
    node.insert("mesh_listen".into(), listen(ports.mesh));
    node.insert("admin_listen".into(), listen(ports.admin));
    node.insert("client_listen".into(), listen(ports.tls));
    node.insert("client_listen_plain".into(), listen(ports.plain));
    node.insert("cert".into(), path("hub1.crt").into());
    node.insert("key".into(), path("hub1.key").into());
    node.insert("network_config".into(), path("network.toml").into());
    node.insert("connexit_notices".into(), false.into());
    for key in ["his", "upgrade", "resume", "ipcheck"] {
        node.remove(key);
    }
    std::fs::write(dir.join("hub1.crt"), &cert.cert_pem)?;
    std::fs::write(dir.join("hub1.key"), &cert.key_pem)?;
    std::fs::write(dir.join("network.toml"), toml::to_string(&network)?)?;
    std::fs::write(dir.join("node.toml"), toml::to_string(&node)?)?;
    // ircd refuses a key or node.toml others can read.
    #[cfg(unix)]
    for file in ["hub1.key", "node.toml"] {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.join(file), std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n() -> Normalizer {
        Normalizer::new("hub.test.net", "Test Hub")
    }

    #[test]
    fn server_names_hosts_and_timestamps_are_placeholders() {
        let n = n();
        assert_eq!(
            n.line(":hub.test.net 329 alice #parity 1765636217")
                .as_deref(),
            Some(":<server> 329 alice #parity <ts>")
        );
        assert_eq!(
            n.line(":alice!alice@192.168.5.1 JOIN #parity").as_deref(),
            Some(":alice!alice@<ip> JOIN #parity")
        );
        assert_eq!(
            n.line(":hub.test.net 333 alice #parity alice :1765636217")
                .as_deref(),
            Some(":<server> 333 alice #parity alice :<ts>")
        );
        assert_eq!(
            n.line(":hub.test.net 312 a b hub.test.net :Test Hub")
                .as_deref(),
            Some(":<server> 312 a b <server> :<description>")
        );
    }

    #[test]
    fn ipv4_needs_four_groups_alone() {
        assert_eq!(replace_ipv4("x 10.0.0.1 y"), "x <ip> y");
        assert_eq!(replace_ipv4("@10.0.0.0/8"), "@<ip>/8");
        assert_eq!(replace_ipv4("u2.10.12.19"), "u2.10.12.19");
        assert_eq!(replace_ipv4("1.2.3"), "1.2.3");
        assert_eq!(replace_ipv4("1.2.3.4.5"), "1.2.3.4.5");
        assert_eq!(replace_ipv4("é 1.2.3.4"), "é <ip>");
    }

    #[test]
    fn build_and_date_texts_are_placeholders() {
        let n = n();
        assert_eq!(
            n.line(":hub.test.net 003 t1 :This server was created Sun Dec 13 2026 at 14:30:17 UTC")
                .as_deref(),
            Some(":<server> 003 t1 :<text>")
        );
        assert_eq!(
            n.line(":hub.test.net 004 t1 hub.test.net u2.10.12.19 diOo biklmnopstv bklov")
                .as_deref(),
            Some(":<server> 004 t1 <server> <version> diOo biklmnopstv bklov")
        );
        assert_eq!(
            n.line(":hub.test.net 351 t1 u2.10.12.19. hub.test.net :B")
                .as_deref(),
            Some(":<server> 351 t1 <version>")
        );
        assert_eq!(
            n.line(":hub.test.net 317 a carol 3 1765636217 :seconds idle, signon time")
                .as_deref(),
            Some(":<server> 317 a carol <n> <n> :seconds idle, signon time")
        );
    }

    #[test]
    fn timestamps_inside_words_dates_and_uptime_are_placeholders() {
        let n = n();
        assert_eq!(
            n.line(":hub.test.net NOTICE * :*** Notice -- HACK(4): op MODE #c +o op [1797174248]")
                .as_deref(),
            Some(":<server> NOTICE * :*** Notice -- HACK(4): op MODE #c +o op [<ts>]")
        );
        assert_eq!(
            n.line(":hub.test.net NOTICE * :*** Notice -- op adding JUPE for j.example, expiring at 1797177970: x")
                .as_deref(),
            Some(":<server> NOTICE * :*** Notice -- op adding JUPE for j.example, expiring at <ts>: x")
        );
        assert_eq!(
            n.line(":hub.test.net 312 alice carol *.testnet :Sun Dec 13 15:05:53 2026")
                .as_deref(),
            Some(":<server> 312 alice carol *.testnet :<date>")
        );
        assert_eq!(
            n.line(":hub.test.net 312 alice carol *.testnet :The testnet Underworld")
                .as_deref(),
            Some(":<server> 312 alice carol *.testnet :The testnet Underworld")
        );
        assert_eq!(
            n.line(":hub.test.net 242 alice :Server Up 0 days, 0:01:51")
                .as_deref(),
            Some(":<server> 242 alice :<text>")
        );
        // Eleven digits are no timestamp.
        assert_eq!(
            n.line(":a!a@h PRIVMSG #c :12345678901").as_deref(),
            Some(":a!a@h PRIVMSG #c :12345678901")
        );
    }

    #[test]
    fn pings_are_dropped_and_tags_hidden() {
        let n = n();
        assert_eq!(n.line("PING :123"), None);
        assert_eq!(n.line(":hub.test.net PONG hub.test.net :sync1"), None);
        assert_eq!(
            n.line("@time=2026-12-13T00:00:00.000Z :a!a@h PRIVMSG #c :x")
                .as_deref(),
            Some("@<tags> :a!a@h PRIVMSG #c :x")
        );
    }

    #[test]
    fn the_single_node_config_parses() {
        let dir = std::env::temp_dir().join(format!("ircu2-diff-render-{}", std::process::id()));
        render_single_node(
            &dir,
            NodePorts {
                plain: 1,
                tls: 2,
                mesh: 3,
                admin: 4,
            },
        )
        .expect("render");
        let node: toml::Table = std::fs::read_to_string(dir.join("node.toml"))
            .expect("node.toml")
            .parse()
            .expect("toml");
        assert_eq!(node["client_listen_plain"].as_str(), Some("127.0.0.1:1"));
        assert!(node.get("his").is_none());
        assert_eq!(
            node["max_rules_version"].as_integer(),
            Some(i64::from(ircu3_core::rules::SUPPORTED_MAX_RULES))
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
