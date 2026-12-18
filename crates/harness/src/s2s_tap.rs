//! `just s2s-tap`: the parts of the `s2s_tap` bin that need no Docker. It finds a node's
//! `just irc-up` container, reads `ircd`'s mesh frame trace lines (tracing target `ircu3::s2s`,
//! on the container's stderr) and prints them readably.
//!
//! A trace line as `ircd` writes it (see `crates/host/src/trace.rs`): a frame sent (`→`) or
//! received (`←`), or a step in the life of a connection (`•`, link `-` before it has an id):
//!
//! ```text
//! 2026-12-12T10:00:00.123456Z ircu3::s2s: hub1 → hub2 link=3 Event {"origin":"1:17…",…}
//! 2026-12-12T10:00:00.100000Z ircu3::s2s: hub1 • hub2 link=- TlsHandshake {"version":…}
//! ```

use anyhow::{bail, ensure};
use serde_json::{Value, json};

/// Tracing target of `ircd`'s frame trace lines.
pub const S2S_TARGET: &str = "ircu3::s2s";
/// Node traced when none is named.
pub const DEFAULT_NODE: &str = crate::topology::TAP_NAME;
/// Kinds of the connection lifecycle lines.
pub const LIFECYCLE_KINDS: [&str; 6] = [
    "Connect",
    "TlsHandshake",
    "Handshake",
    "HandshakeFailed",
    "LinkUp",
    "LinkDown",
];
/// `--filter` name standing for every lifecycle kind.
const LIFECYCLE_FILTER: &str = "lifecycle";

/// Which links `--reconnect` drops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reconnect {
    All,
    Peer(String),
}

impl Reconnect {
    /// The `POST /links/drop` body.
    pub fn body(&self) -> Value {
        match self {
            Reconnect::All => json!({}),
            Reconnect::Peer(p) => json!({ "peer": p }),
        }
    }
}

/// `s2s_tap` command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapArgs {
    /// Member whose container is followed.
    pub node: String,
    /// Print each frame as one JSON object instead of the readable form.
    pub json: bool,
    /// Frame kinds to show (lowercase); empty shows every kind.
    pub kinds: Vec<String>,
    /// Snapshot chunk data in full (sets `full` through `/trace`; not for the tap, whose
    /// settings come from its config).
    pub full: bool,
    /// Show beacons too (hidden by default unless `--filter` names them).
    pub all: bool,
    /// Drop the node's links once following, so that they handshake again (not for the tap).
    pub reconnect: Option<Reconnect>,
}

/// Seconds between beacon summaries while beacons are hidden.
pub const BEACON_SUMMARY_SECS: u64 = 10;

pub const USAGE: &str = "\
Usage: s2s_tap [<node>] [--json] [--filter <kind>[,<kind>...]] [--all] [--full]
               [--reconnect[=<peer>]]

Shows the mesh (server-to-server) trace of one node of the running `just irc-up` network
(container ircu3-<run>-<node>, the most recent run if there are several): every frame, and
each step of its connections (connect, TLS handshake, link up and down).

Without <node> (or with `tap`): starts the tap, the idle member IRCU3_TAP=<hub> configures,
and shows its trace from its first line: the connection from its hub, the TLS handshake, the
Hello exchange and the initial sync, then live traffic. Ctrl-C stops the tap again, so the next
run shows a fresh join. A tap that is already running (another viewer) is followed live and
left running.

With any other <node>: tracing is switched on through its admin endpoint (POST /trace), shown
from then on, and switched back to what it was on exit.

Beacons are hidden (a summary line every 10 s instead) unless --all, or --filter names them.

  --json               one JSON object per line instead of the readable form
  --filter <kind>      only these kinds; may be repeated. Frames: Preamble, Hello, Event, Ack,
                       Beacon, ReplayRequest, SnapshotRequest, Snapshot, Bye, Message, Query,
                       QueryReply, Echo. Connections:
                       Connect, TlsHandshake, HandshakeFailed, LinkUp, LinkDown, or
                       `lifecycle` for all of these
  --all                every kind, beacons included
  --full               snapshot chunk data in full instead of summarised (not for the tap)
  --reconnect[=<peer>] once following, drop the node's links (to <peer> only, if given)
                       through its admin endpoint (POST /links/drop), so that they are dialled
                       again and the handshake can be watched live (not for the tap: starting
                       it shows its handshake)";

impl TapArgs {
    /// Parses the arguments after the program name. `Ok(None)` asks for the usage text.
    pub fn parse(args: &[String]) -> anyhow::Result<Option<TapArgs>> {
        let mut node = None;
        let mut out = TapArgs {
            node: String::new(),
            json: false,
            kinds: Vec::new(),
            full: false,
            all: false,
            reconnect: None,
        };
        let mut it = args.iter();
        while let Some(arg) = it.next() {
            match arg.as_str() {
                "-h" | "--help" => return Ok(None),
                "--json" => out.json = true,
                "--full" => out.full = true,
                "--all" => out.all = true,
                "--reconnect" => out.reconnect = Some(Reconnect::All),
                other if other.starts_with("--reconnect=") => {
                    let peer = other["--reconnect=".len()..].trim();
                    ensure!(!peer.is_empty(), "--reconnect= needs a peer name");
                    out.reconnect = Some(Reconnect::Peer(peer.to_string()));
                }
                "--filter" => {
                    let Some(v) = it.next() else {
                        bail!("--filter needs a frame kind");
                    };
                    out.kinds.extend(kinds(v));
                }
                other if other.starts_with("--filter=") => {
                    out.kinds.extend(kinds(&other["--filter=".len()..]));
                }
                other if other.starts_with('-') => bail!("unknown option {other:?}"),
                other => {
                    ensure!(node.is_none(), "more than one node given: {other:?}");
                    node = Some(other.to_string());
                }
            }
        }
        out.node = node.unwrap_or_else(|| DEFAULT_NODE.to_string());
        ensure!(
            !(out.full && out.is_tap()),
            "--full switches tracing through the admin endpoint, which the tap is not traced through"
        );
        ensure!(
            !(out.reconnect.is_some() && out.is_tap()),
            "--reconnect is for a running node; starting the tap already shows its handshake"
        );
        Ok(Some(out))
    }

    /// Whether the followed node is the tap (started by the viewer).
    pub fn is_tap(&self) -> bool {
        self.node == DEFAULT_NODE
    }

    /// Whether lines of `kind` are shown. Beacons only with `--all` or when a filter names
    /// them.
    pub fn shows(&self, kind: &str) -> bool {
        if self.kinds.is_empty() {
            return self.all || kind != BEACON;
        }
        self.kinds.iter().any(|k| {
            k.eq_ignore_ascii_case(kind)
                || (k == LIFECYCLE_FILTER && LIFECYCLE_KINDS.contains(&kind))
        })
    }

    /// Whether beacons are left out (and summarised instead).
    pub fn beacons_hidden(&self) -> bool {
        !self.shows(BEACON)
    }
}

/// Frame kind of beacons.
const BEACON: &str = "Beacon";

/// Arguments of the `docker logs` command following `container`: from `since` (an RFC 3339
/// time, e.g. when the viewer started it), else only lines logged from now on.
pub fn docker_logs_args(container: &str, since: Option<&str>) -> Vec<String> {
    let mut args = vec!["logs", "-f"];
    match since {
        Some(t) => args.extend(["--since", t]),
        None => args.extend(["--tail", "0"]),
    }
    args.push(container);
    args.into_iter().map(str::to_string).collect()
}

/// Arguments of the `docker ps` command listing containers to pick `node`'s from: the tap's
/// may be stopped (it idles until the viewer starts it), any other node's must be running.
pub fn docker_ps_args(node: &str) -> Vec<&'static str> {
    let mut args = vec!["ps"];
    if node == DEFAULT_NODE {
        args.push("-a");
    }
    args.extend(["--format", "{{.CreatedAt}}\t{{.Names}}"]);
    args
}

/// Beacons counted between summaries while they are hidden.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BeaconTally {
    received: u64,
    sent: u64,
    /// Peers beacons came from or went to.
    peers: std::collections::BTreeSet<String>,
}

impl BeaconTally {
    /// Counts `l` if it is a beacon; returns whether it was.
    pub fn record(&mut self, l: &TraceLine) -> bool {
        if l.kind != BEACON {
            return false;
        }
        match l.dir {
            Dir::Received => self.received += 1,
            Dir::Sent => self.sent += 1,
            Dir::Lifecycle => return false,
        }
        self.peers.insert(l.peer.clone());
        true
    }

    /// The summary line of the beacons counted so far (`None` if there were none), and a
    /// fresh count.
    pub fn take_summary(&mut self) -> Option<String> {
        let t = std::mem::take(self);
        if t.received == 0 && t.sent == 0 {
            return None;
        }
        let peers: Vec<&str> = t.peers.iter().map(String::as_str).collect();
        Some(format!(
            "beacons: {} in, {} out, with {} (hidden; --all to show)",
            t.received,
            t.sent,
            peers.join(" ")
        ))
    }
}

fn kinds(list: &str) -> impl Iterator<Item = String> + '_ {
    list.split(',')
        .map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
}

/// Whether `container` is node `node`'s container of some run: `ircu3-<8 hex>-<node>`.
pub fn is_node_container(container: &str, node: &str) -> bool {
    let Some(rest) = container.strip_prefix("ircu3-") else {
        return false;
    };
    let Some((run, name)) = rest.split_once('-') else {
        return false;
    };
    run.len() == 8
        && run
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && name == node
}

/// The container of `node` from `docker ps --format '{{.CreatedAt}}\t{{.Names}}'` output: the
/// most recently created one if several runs are up.
pub fn pick_container(ps: &str, node: &str) -> Option<String> {
    ps.lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(created, name)| (created.trim(), name.trim()))
        .filter(|(_, name)| is_node_container(name, node))
        // `CreatedAt` is `YYYY-MM-DD HH:MM:SS …`: ordered as text. `max_by` keeps the last
        // of equal ones, so iterate in reverse to keep docker's (newest first) order on ties.
        .rev()
        .max_by(|a, b| a.0.cmp(b.0))
        .map(|(_, name)| name.to_string())
}

/// `http://host:port` of a `docker port <container> 8080/tcp` answer (first binding; an
/// unspecified host address means loopback).
pub fn admin_url_from_port(output: &str) -> Option<String> {
    let first = output.lines().map(str::trim).find(|l| !l.is_empty())?;
    let (host, port) = first.rsplit_once(':')?;
    port.parse::<u16>().ok()?;
    let host = match host {
        "0.0.0.0" | "[::]" | "" => "127.0.0.1",
        h => h,
    };
    Some(format!("http://{host}:{port}"))
}

/// Which way a traced frame went, seen from the traced node, or a connection lifecycle line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Sent,
    Received,
    Lifecycle,
}

impl Dir {
    fn token(self) -> &'static str {
        match self {
            Dir::Sent => "→",
            Dir::Received => "←",
            Dir::Lifecycle => "•",
        }
    }
}

/// One parsed trace line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceLine {
    /// The timestamp as logged (RFC 3339).
    pub ts: String,
    pub local: String,
    pub dir: Dir,
    /// The peer's member name; `?` for an accepted connection not identified yet.
    pub peer: String,
    /// `None` for a connection that is not (yet) a link.
    pub link: Option<u64>,
    pub kind: String,
    /// The frame body or lifecycle content, JSON as logged.
    pub body: String,
}

/// Parses one log line; `None` for anything that is not a trace line.
pub fn parse_line(line: &str) -> Option<TraceLine> {
    let marker = format!("{S2S_TARGET}: ");
    let at = line.find(&marker)?;
    let ts = line[..at].split_whitespace().next()?.to_string();
    let rest = &line[at + marker.len()..];
    let mut parts = rest.splitn(6, ' ');
    let local = parts.next()?.to_string();
    let dir = match parts.next()? {
        "→" => Dir::Sent,
        "←" => Dir::Received,
        "•" => Dir::Lifecycle,
        _ => return None,
    };
    let peer = parts.next()?.to_string();
    let link = match parts.next()?.strip_prefix("link=")? {
        "-" => None,
        id => Some(id.parse().ok()?),
    };
    let kind = parts.next()?.to_string();
    let body = parts.next().unwrap_or_default().trim_end().to_string();
    Some(TraceLine {
        ts,
        local,
        dir,
        peer,
        link,
        kind,
        body,
    })
}

/// `HH:MM:SS.mmm` of an RFC 3339 timestamp (the input unchanged if it is not one).
fn clock_time(ts: &str) -> &str {
    ts.split_once('T')
        .map(|(_, t)| t.get(..12).unwrap_or(t))
        .unwrap_or(ts)
}

const GREEN: &str = "\x1b[32m";
const CYAN: &str = "\x1b[36m";
const YELLOW: &str = "\x1b[33m";
const RED: &str = "\x1b[31m";
const DIM: &str = "\x1b[2m";
const BOLD: &str = "\x1b[1m";
const RESET: &str = "\x1b[0m";

/// The readable form: `HH:MM:SS.mmm hub1 → hub2 #3 Event {…}` (`•` and `#-` for a connection
/// that is not a link yet); when `colour`, sent frames green, received ones cyan, lifecycle
/// lines yellow and failed handshakes red.
pub fn render_pretty(l: &TraceLine, colour: bool) -> String {
    let time = clock_time(&l.ts);
    let link = l.link.map_or_else(|| "-".to_string(), |id| id.to_string());
    let head = format!("{} {} {:<6} #{link:<3}", l.local, l.dir.token(), l.peer);
    if !colour {
        return format!("{time} {head} {:<15} {}", l.kind, l.body);
    }
    let c = match l.dir {
        Dir::Sent => GREEN,
        Dir::Received => CYAN,
        Dir::Lifecycle if l.kind == "HandshakeFailed" => RED,
        Dir::Lifecycle => YELLOW,
    };
    format!(
        "{DIM}{time}{RESET} {c}{head}{RESET} {BOLD}{:<15}{RESET} {}",
        l.kind, l.body
    )
}

/// The `--json` form: one object with `ts`, `dir` (`sent`/`received`/`lifecycle`), `local`,
/// `peer`, `link` (null before a connection is a link), `kind` and `frame` (the body as JSON, or
/// as a string if it is not JSON).
pub fn render_json(l: &TraceLine) -> String {
    let frame = serde_json::from_str::<Value>(&l.body).unwrap_or_else(|_| l.body.clone().into());
    let dir = match l.dir {
        Dir::Sent => "sent",
        Dir::Received => "received",
        Dir::Lifecycle => "lifecycle",
    };
    json!({
        "ts": l.ts,
        "dir": dir,
        "local": l.local,
        "peer": l.peer,
        "link": l.link,
        "kind": l.kind,
        "frame": frame,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(a: &[&str]) -> anyhow::Result<Option<TapArgs>> {
        TapArgs::parse(&a.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    const LINE: &str = r#"2026-12-12T10:00:00.123456Z ircu3::s2s: hub1 → hub2 link=3 Ack {"origin":"2:7","seq":5}"#;

    #[test]
    fn args_default_to_the_tap() {
        let a = args(&[]).expect("parse").expect("args");
        assert_eq!(
            a,
            TapArgs {
                node: "tap".into(),
                json: false,
                kinds: vec![],
                full: false,
                all: false,
                reconnect: None,
            }
        );
        assert!(a.is_tap());
        assert!(a.shows("Ack") && a.shows("Event") && a.shows("LinkUp"));
        // Beacons are hidden by default.
        assert!(!a.shows("Beacon"));
        assert!(a.beacons_hidden());
    }

    #[test]
    fn beacons_show_with_all_or_when_filtered_for() {
        let a = args(&["--all"]).expect("parse").expect("args");
        assert!(a.shows("Beacon") && a.shows("Ack"));
        assert!(!a.beacons_hidden());
        let a = args(&["--filter", "beacon"]).expect("parse").expect("args");
        assert!(a.shows("Beacon") && !a.shows("Ack"));
        assert!(!a.beacons_hidden());
        let a = args(&["--filter", "ack"]).expect("parse").expect("args");
        assert!(a.beacons_hidden());
    }

    #[test]
    fn args_take_reconnect_for_nodes_other_than_the_tap() {
        let a = args(&["hub2", "--reconnect"])
            .expect("parse")
            .expect("args");
        assert_eq!(a.reconnect, Some(Reconnect::All));
        assert!(!a.is_tap());
        let a = args(&["hub2", "--reconnect=hub1"])
            .expect("parse")
            .expect("args");
        assert_eq!(a.reconnect, Some(Reconnect::Peer("hub1".into())));
        assert!(args(&["hub2", "--reconnect="]).is_err(), "empty peer");
        let e = args(&["--reconnect"]).expect_err("tap").to_string();
        assert!(e.contains("tap"), "{e}");
        assert!(args(&["--live"]).is_err(), "no such option");
    }

    #[test]
    fn beacon_tally_summarises_and_resets() {
        let mut t = BeaconTally::default();
        assert_eq!(t.take_summary(), None);
        let beacon = |dir: Dir, peer: &str| TraceLine {
            ts: "t".into(),
            local: "tap".into(),
            dir,
            peer: peer.into(),
            link: Some(1),
            kind: "Beacon".into(),
            body: "{}".into(),
        };
        assert!(t.record(&beacon(Dir::Received, "hub1")));
        assert!(t.record(&beacon(Dir::Received, "hub1")));
        assert!(t.record(&beacon(Dir::Sent, "hub1")));
        assert!(t.record(&beacon(Dir::Received, "hub2")));
        let mut ack = beacon(Dir::Received, "hub3");
        ack.kind = "Ack".into();
        assert!(!t.record(&ack));
        assert_eq!(
            t.take_summary().as_deref(),
            Some("beacons: 3 in, 1 out, with hub1 hub2 (hidden; --all to show)")
        );
        assert_eq!(t.take_summary(), None, "reset");
    }

    #[test]
    fn reconnect_asks_for_the_links_to_drop() {
        assert_eq!(Reconnect::All.body(), json!({}));
        assert_eq!(
            Reconnect::Peer("hub1".into()).body(),
            json!({"peer": "hub1"})
        );
    }

    #[test]
    fn logs_are_followed_from_the_start_or_from_now() {
        // A tap the viewer started: everything since that start.
        assert_eq!(
            docker_logs_args("ircu3-0badf00d-tap", Some("2026-12-12T10:00:00.5Z")),
            [
                "logs",
                "-f",
                "--since",
                "2026-12-12T10:00:00.5Z",
                "ircu3-0badf00d-tap"
            ]
        );
        // Any other node (or a tap already running): from now on.
        assert_eq!(
            docker_logs_args("c", None),
            ["logs", "-f", "--tail", "0", "c"]
        );
    }

    #[test]
    fn the_idle_tap_is_looked_up_among_stopped_containers_too() {
        assert_eq!(
            docker_ps_args("tap"),
            ["ps", "-a", "--format", "{{.CreatedAt}}\t{{.Names}}"]
        );
        assert_eq!(
            docker_ps_args("hub1"),
            ["ps", "--format", "{{.CreatedAt}}\t{{.Names}}"]
        );
    }

    #[test]
    fn filters_name_lifecycle_kinds_or_all_of_them() {
        let a = args(&["--filter", "LinkUp,linkdown"])
            .expect("parse")
            .expect("args");
        assert!(a.shows("LinkUp") && a.shows("LinkDown"));
        assert!(!a.shows("Connect") && !a.shows("Hello"));
        let a = args(&["--filter=lifecycle,hello"])
            .expect("parse")
            .expect("args");
        for kind in LIFECYCLE_KINDS {
            assert!(a.shows(kind), "{kind}");
        }
        assert!(a.shows("Hello"));
        assert!(!a.shows("Event"));
    }

    #[test]
    fn args_take_node_json_filters_and_full() {
        let a = args(&[
            "hub1",
            "--json",
            "--filter",
            "Event,ack",
            "--filter=Hello",
            "--full",
        ])
        .expect("parse")
        .expect("args");
        assert_eq!(a.node, "hub1");
        assert!(a.json && a.full);
        assert_eq!(a.kinds, ["event", "ack", "hello"]);
        assert!(a.shows("Event") && a.shows("Ack") && a.shows("Hello"));
        assert!(!a.shows("Beacon"));
    }

    #[test]
    fn bad_args_are_errors() {
        assert!(args(&["--filter"]).is_err());
        assert!(args(&["--bogus"]).is_err());
        assert!(args(&["hub1", "hub2"]).is_err());
        assert!(args(&["--full"]).is_err(), "--full on the tap");
        assert!(args(&["--help"]).expect("parse").is_none());
    }

    #[test]
    fn node_containers_follow_the_run_naming() {
        assert!(is_node_container("ircu3-0badf00d-hub1", "hub1"));
        assert!(is_node_container("ircu3-0badf00d-tap", "tap"));
        assert!(!is_node_container("ircu3-0badf00d-hub10", "hub1"));
        assert!(!is_node_container("ircu3-0BADF00D-hub1", "hub1"));
        assert!(!is_node_container("ircu3-badf00d-hub1", "hub1"));
        assert!(!is_node_container("other-0badf00d-hub1", "hub1"));
        assert!(!is_node_container("ircu3-0badf00d", "hub1"));
    }

    #[test]
    fn the_most_recent_run_wins() {
        let ps = "\
2026-12-12 09:00:00 +0100 CET\tircu3-00000001-hub1
2026-12-12 10:00:00 +0100 CET\tircu3-00000002-hub1
2026-12-12 10:00:00 +0100 CET\tircu3-00000002-hub2
2026-12-12 11:00:00 +0100 CET\tircu3-spike-hub1
";
        assert_eq!(
            pick_container(ps, "hub1").as_deref(),
            Some("ircu3-00000002-hub1")
        );
        assert_eq!(pick_container(ps, "tap"), None);
        // Equal times: docker's order (newest first) decides.
        let tie = "t\tircu3-0000000a-tap\nt\tircu3-0000000b-tap\n";
        assert_eq!(
            pick_container(tie, "tap").as_deref(),
            Some("ircu3-0000000a-tap")
        );
    }

    #[test]
    fn admin_url_from_docker_port_output() {
        assert_eq!(
            admin_url_from_port("127.0.0.1:55001\n").as_deref(),
            Some("http://127.0.0.1:55001")
        );
        assert_eq!(
            admin_url_from_port("0.0.0.0:55001\n[::]:55001\n").as_deref(),
            Some("http://127.0.0.1:55001")
        );
        assert_eq!(admin_url_from_port(""), None);
        assert_eq!(admin_url_from_port("nonsense"), None);
    }

    #[test]
    fn trace_lines_parse() {
        let l = parse_line(LINE).expect("trace line");
        assert_eq!(
            l,
            TraceLine {
                ts: "2026-12-12T10:00:00.123456Z".into(),
                local: "hub1".into(),
                dir: Dir::Sent,
                peer: "hub2".into(),
                link: Some(3),
                kind: "Ack".into(),
                body: r#"{"origin":"2:7","seq":5}"#.into(),
            }
        );
        let rx = parse_line(&LINE.replace('→', "←")).expect("trace line");
        assert_eq!(rx.dir, Dir::Received);
        // With the level shown, as a RUST_LOG-style subscriber writes it.
        let with_level = LINE.replace("Z ircu3", "Z  INFO ircu3");
        assert_eq!(parse_line(&with_level).expect("line").kind, "Ack");
        for other in [
            "2026-12-12T10:00:00Z  INFO ircd::runtime: link up link=1 peer=2",
            "2026-12-12T10:00:00Z ircu3::s2s: mesh frame tracing on",
            "",
        ] {
            assert_eq!(parse_line(other), None, "{other}");
        }
    }

    /// Remote query frames parse, filter and show like any other kind (and are no beacons).
    #[test]
    fn query_frame_lines_parse_and_filter() {
        let line = LINE.replace(
            r#"Ack {"origin":"2:7","seq":5}"#,
            r#"QueryReply {"origin":"3:7","to":"1:7","id":9,"ttl":2,"bytes":2,"sha256":"00","head":"6f6b"}"#,
        );
        let l = parse_line(&line).expect("trace line");
        assert_eq!(l.kind, "QueryReply");
        assert!(render_pretty(&l, false).contains("QueryReply      {"));
        let a = args(&["--filter", "query,queryreply"])
            .expect("parse")
            .expect("args");
        assert!(a.shows("Query") && a.shows("QueryReply") && !a.shows("Message"));
        let all = args(&[]).expect("parse").expect("args");
        assert!(all.shows("Query") && all.shows("QueryReply"));
        assert!(USAGE.contains("Message, Query,\n") && USAGE.contains("QueryReply, Echo."));
    }

    #[test]
    fn pretty_form_is_one_readable_line() {
        let l = parse_line(LINE).expect("line");
        let plain = render_pretty(&l, false);
        assert_eq!(
            plain,
            r#"10:00:00.123 hub1 → hub2   #3   Ack             {"origin":"2:7","seq":5}"#
        );
        let coloured = render_pretty(&l, true);
        assert!(
            coloured.contains(GREEN) && coloured.contains(RESET),
            "{coloured}"
        );
        let rx = parse_line(&LINE.replace('→', "←")).expect("line");
        assert!(render_pretty(&rx, true).contains(CYAN));
    }

    #[test]
    fn json_form_nests_the_frame() {
        let l = parse_line(LINE).expect("line");
        let v: Value = serde_json::from_str(&render_json(&l)).expect("JSON");
        assert_eq!(v["dir"], "sent");
        assert_eq!(v["link"], 3);
        assert_eq!(v["kind"], "Ack");
        assert_eq!(v["frame"]["seq"], 5);
        let mut odd = l.clone();
        odd.body = "not json".into();
        let v: Value = serde_json::from_str(&render_json(&odd)).expect("JSON");
        assert_eq!(v["frame"], "not json");
    }

    const CONNECT: &str = r#"2026-12-12T10:00:00.100000Z ircu3::s2s: hub2 • ? link=- Connect {"dir":"accept","local":"10.0.0.2:4000","remote":"10.0.0.1:40000"}"#;
    const LINK_UP: &str = r#"2026-12-12T10:00:00.104000Z ircu3::s2s: tap • hub1 link=1 LinkUp {"dir":"dial","local":"10.0.0.9:40000","remote":"10.0.0.1:4000"}"#;
    const FAILED: &str = r#"2026-12-12T10:00:00.105000Z ircu3::s2s: hub2 • ? link=- HandshakeFailed {"stage":"handshake","error":"invalid peer certificate"}"#;

    #[test]
    fn lifecycle_lines_parse() {
        let l = parse_line(CONNECT).expect("lifecycle line");
        assert_eq!(l.dir, Dir::Lifecycle);
        assert_eq!(l.local, "hub2");
        assert_eq!(l.peer, "?");
        assert_eq!(l.link, None);
        assert_eq!(l.kind, "Connect");
        assert!(l.body.starts_with(r#"{"dir":"accept""#), "{}", l.body);
        let up = parse_line(LINK_UP).expect("lifecycle line");
        assert_eq!((up.link, up.kind.as_str()), (Some(1), "LinkUp"));
        assert_eq!(parse_line(FAILED).expect("line").kind, "HandshakeFailed");
        // A link that is neither a number nor `-` is not a trace line.
        assert_eq!(parse_line(&LINK_UP.replace("link=1", "link=x")), None);
    }

    #[test]
    fn lifecycle_lines_render_distinctly() {
        let up = parse_line(LINK_UP).expect("line");
        assert_eq!(
            render_pretty(&up, false),
            r#"10:00:00.104 tap • hub1   #1   LinkUp          {"dir":"dial","local":"10.0.0.9:40000","remote":"10.0.0.1:4000"}"#
        );
        let connect = parse_line(CONNECT).expect("line");
        assert!(
            render_pretty(&connect, false).starts_with("10:00:00.100 hub2 • ?      #-   Connect "),
            "{}",
            render_pretty(&connect, false)
        );
        let coloured = render_pretty(&up, true);
        assert!(coloured.contains(YELLOW), "{coloured}");
        assert!(!coloured.contains(GREEN) && !coloured.contains(CYAN));
        let failed = render_pretty(&parse_line(FAILED).expect("line"), true);
        assert!(failed.contains(RED), "{failed}");

        let v: Value = serde_json::from_str(&render_json(&connect)).expect("JSON");
        assert_eq!(v["dir"], "lifecycle");
        assert_eq!(v["link"], Value::Null);
        assert_eq!(v["kind"], "Connect");
        assert_eq!(v["frame"]["remote"], "10.0.0.1:40000");
        let v: Value = serde_json::from_str(&render_json(&up)).expect("JSON");
        assert_eq!(v["link"], 1);
    }
}
