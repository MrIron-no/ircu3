//! Server notices (IRCu's `snomask.h` bits, `send.c:sendto_opmask_butone`, `s_user.c` snomask parsing).
//!
//! A server notice is `:<server> NOTICE * :*** Notice -- <text>`, sent to every local client whose server notice mask
//! has the notice's bit ([`notice_line`]). The mask is node-local (IRCu keeps it per connection too); notices are
//! derived on each node from what it sees: nothing crosses the mesh.
//!
//! The bits up to [`SNO_AUTH`] are IRCu's, with IRCu's default masks. ircu3 adds bits for what IRCu has no notice
//! for (nick changes, other servers' clients, mesh diagnostics): every one is operator-only (part of [`SNO_OPER`]) and
//! none is in a default mask, so an operator opts in with `MODE <nick> +s +<mask>`.

use crate::line::IrcLine;
use crate::numeric;

/// Unsorted old messages.
pub const SNO_OLDSNO: u32 = 0x1;
/// Server kills (nick collisions).
pub const SNO_SERVKILL: u32 = 0x2;
/// Operator kills.
pub const SNO_OPERKILL: u32 = 0x4;
/// Desyncs.
pub const SNO_HACK2: u32 = 0x8;
/// Temporary desyncs.
pub const SNO_HACK3: u32 = 0x10;
/// Unauthorized connections.
pub const SNO_UNAUTH: u32 = 0x20;
/// Common TCP or socket errors.
pub const SNO_TCPCOMMON: u32 = 0x40;
/// Too many connections.
pub const SNO_TOOMANY: u32 = 0x80;
/// Uworld actions on channels.
pub const SNO_HACK4: u32 = 0x100;
/// G-lines.
pub const SNO_GLINE: u32 = 0x200;
/// Net join/break, etc.
pub const SNO_NETWORK: u32 = 0x400;
/// IP mismatches.
pub const SNO_IPMISMATCH: u32 = 0x800;
/// Host throttle add/remove notices.
pub const SNO_THROTTLE: u32 = 0x1000;
/// Old operator-only messages.
pub const SNO_OLDREALOP: u32 = 0x2000;
/// Client connect/exit.
pub const SNO_CONNEXIT: u32 = 0x4000;
/// Automatic G-lines.
pub const SNO_AUTO: u32 = 0x8000;
/// Debugging messages (IRCu: DEBUGMODE only).
pub const SNO_DEBUG: u32 = 0x10000;
/// IAuth notices.
pub const SNO_AUTH: u32 = 0x20000;

/// ircu3: nick changes of every visible user (IRCu has none; the text is Nefarious's `SNO_NICKCHG`).
pub const SNO_NICKCHG: u32 = 0x40000;
/// ircu3: other servers' clients connecting and exiting and gaining or losing operator status, and any client losing
/// it, as this node sees them (IRCu's `SNO_CONNEXIT` and its `OPER` notice are local only).
pub const SNO_REMOTECONNEXIT: u32 = 0x80000;
/// ircu3: mesh details: the handshake and sync stages of this node's links beyond those on [`SNO_NETWORK`] and
/// [`SNO_OLDSNO`], protocol switches, restarted servers, network config versions.
pub const SNO_MESH: u32 = 0x100000;

/// IRCu's `SNO_ALL` (without DEBUGMODE) plus ircu3's bits.
pub const SNO_ALL: u32 = 0x2ffff | SNO_NICKCHG | SNO_REMOTECONNEXIT | SNO_MESH;
/// Operator-only bits: IRCu's `SNO_OPER` plus ircu3's.
pub const SNO_OPER: u32 = SNO_CONNEXIT | SNO_OLDREALOP | SNO_AUTH | ircu3_bits();
/// What a non-operator may hold.
pub const SNO_USER: u32 = SNO_ALL & !SNO_OPER;
/// A user's `+s` without a mask.
pub const SNO_DEFAULT: u32 = SNO_NETWORK | SNO_OPERKILL | SNO_GLINE;
/// An operator's `+s` without a mask, and what `OPER` adds.
pub const SNO_OPERDEFAULT: u32 = SNO_DEFAULT | SNO_HACK2 | SNO_HACK4 | SNO_THROTTLE | SNO_OLDSNO;
/// Kept on registration (IRCu `SNO_NOISY`).
pub const SNO_NOISY: u32 = SNO_SERVKILL | SNO_UNAUTH;

const fn ircu3_bits() -> u32 {
    SNO_NICKCHG | SNO_REMOTECONNEXIT | SNO_MESH
}

/// `008 RPL_SNOMASK`.
pub const RPL_SNOMASK: &str = "008";

/// IRCu's `is_snomask`: `word` has a digit before any letter.
pub fn is_snomask(word: &str) -> bool {
    for c in word.chars() {
        if c.is_ascii_digit() {
            return true;
        }
        if c.is_ascii_alphabetic() {
            return false;
        }
    }
    false
}

/// IRCu's `umode_make_snomask`: `old` changed by `arg` (`<n>`, `+<n>` or `-<n>`) under `+s` (`adding`) or `-s`.
pub fn make_snomask(old: u32, arg: &str, adding: bool) -> u32 {
    enum Op {
        Add,
        Del,
        Set,
    }
    let (op, rest) = if let Some(rest) = arg.strip_prefix('+') {
        (if adding { Op::Add } else { Op::Del }, rest)
    } else if let Some(rest) = arg.strip_prefix('-') {
        (if adding { Op::Del } else { Op::Add }, rest)
    } else {
        (if adding { Op::Set } else { Op::Del }, arg)
    };
    let new = atoi(rest);
    match op {
        Op::Del => old & !new,
        Op::Add => new | old,
        Op::Set => new,
    }
}

/// C `atoi` cast to `unsigned int`: optional whitespace and sign, then digits; anything else ends it (0 if none).
fn atoi(s: &str) -> u32 {
    let s = s.trim_start();
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    // `(unsigned int)atoi(...)`: the low 32 bits (C leaves overflow undefined; this wraps).
    let mut n: u32 = 0;
    for c in digits.chars() {
        let Some(d) = c.to_digit(10) else {
            break;
        };
        n = n.wrapping_mul(10).wrapping_add(d);
    }
    if neg { n.wrapping_neg() } else { n }
}

/// `:<server> 008 <nick> <mask> :: Server notice mask (<%#x>)`.
pub fn rpl_snomask(server: &str, nick: &str, mask: u32) -> IrcLine {
    let mut line = numeric::numeric(server, RPL_SNOMASK, nick, vec![mask.to_string()]);
    numeric::push_text(
        &mut line,
        &format!(": Server notice mask ({})", hex_alt(mask)),
    );
    line
}

/// C's `%#x`: `0x` before a non-zero value, `0` alone.
fn hex_alt(n: u32) -> String {
    if n == 0 {
        "0".to_string()
    } else {
        format!("{n:#x}")
    }
}

/// `:<server> NOTICE * :*** Notice -- <text>` (IRCu `vsendto_opmask_butone`; the real server name, not head-in-sand's).
pub fn notice_line(server: &str, text: &str) -> IrcLine {
    let mut line = IrcLine {
        prefix: Some(server.to_string()),
        command: "NOTICE".to_string(),
        params: vec!["*".to_string()],
        ..IrcLine::default()
    };
    numeric::push_text(&mut line, &format!("*** Notice -- {text}"));
    line
}

/// The texts of the server notices, IRCu's where IRCu has one (see the module docs and).
pub mod text {
    use std::fmt::Write as _;

    /// IRCu `register_user` (`SNO_CONNEXIT`): `Client connecting: <nick> (<user>@<host>) [<ip>] {<class>} [<realname>]
    /// <<numnick>>`: `class` is the connection class the client was admitted to; ircu3 shows the session id where
    /// IRCu shows the P10 numeric.
    pub fn client_connecting(
        nick: &str,
        user: &str,
        host: &str,
        ip: &str,
        class: &str,
        realname: &str,
        id: &str,
    ) -> String {
        format!("Client connecting: {nick} ({user}@{host}) [{ip}] {{{class}}} [{realname}] <{id}>")
    }

    /// IRCu `exit_one_client` (`SNO_CONNEXIT`): `Client exiting: <nick> (<user>@<host>) [<reason>] [<ip>] <<numnick>>`.
    pub fn client_exiting(
        nick: &str,
        user: &str,
        host: &str,
        reason: &str,
        ip: &str,
        id: &str,
    ) -> String {
        format!("Client exiting: {nick} ({user}@{host}) [{reason}] [{ip}] <{id}>")
    }

    /// ircu3 (resume.md, `SNO_CONNEXIT`): a local client's session was held for a resume after its connection went.
    pub fn client_held(
        nick: &str,
        user: &str,
        host: &str,
        reason: &str,
        ip: &str,
        id: &str,
    ) -> String {
        format!("Client held: {nick} ({user}@{host}) [{reason}] [{ip}] <{id}>")
    }

    /// ircu3 (resume.md, `SNO_CONNEXIT`): a session was resumed here from `new_ip` (`old_ip`: its address before, if
    /// this server knew it).
    pub fn client_resumed(
        nick: &str,
        user: &str,
        host: &str,
        new_ip: &str,
        old_ip: &str,
        id: &str,
    ) -> String {
        format!("Client resumed: {nick} ({user}@{host}) [{new_ip}] from [{old_ip}] <{id}>")
    }

    /// ircu3 (`SNO_REMOTECONNEXIT`): another server's client appeared while its server stayed visible.
    pub fn remote_connecting(
        nick: &str,
        user: &str,
        host: &str,
        realname: &str,
        server: &str,
    ) -> String {
        format!("Remote client connecting: {nick} ({user}@{host}) [{realname}] <{server}>")
    }

    /// ircu3 (`SNO_REMOTECONNEXIT`): another server's client left while its server stayed visible.
    pub fn remote_exiting(
        nick: &str,
        user: &str,
        host: &str,
        reason: &str,
        server: &str,
    ) -> String {
        format!("Remote client exiting: {nick} ({user}@{host}) [{reason}] <{server}>")
    }

    /// ircu3 (`SNO_NICKCHG`, Nefarious's text): `Nick change: From <old> to <new> [<user>@<host>] <<server>>`.
    pub fn nick_change(old: &str, new: &str, user: &str, host: &str, server: &str) -> String {
        format!("Nick change: From {old} to {new} [{user}@{host}] <{server}>")
    }

    /// IRCu `m_oper` (`SNO_OLDREALOP`): `Failed OPER attempt by <nick> (<user>@<host>)`.
    pub fn failed_oper(nick: &str, user: &str, host: &str) -> String {
        format!("Failed OPER attempt by {nick} ({user}@{host})")
    }

    /// IRCu `m_oper` (`SNO_OLDSNO`): `<nick> (<user>@<host>) is now operator`, without IRCu's `(O)`/`(o)` suffix:
    /// that letter tells a global from a local operator, and operator classes left only one kind.
    pub fn now_operator(nick: &str, user: &str, host: &str) -> String {
        format!("{nick} ({user}@{host}) is now operator")
    }

    /// ircu3 (`SNO_REMOTECONNEXIT`): another server's user became an operator (the status is replicated; IRCu
    /// notices only its own clients' `OPER`): IRCu's text with the user's server.
    pub fn remote_now_operator(nick: &str, user: &str, host: &str, server: &str) -> String {
        format!("{} <{server}>", now_operator(nick, user, host))
    }

    /// ircu3 (`SNO_OLDREALOP`): an operator grant this server could not apply (an `[[oper]]` entry or the
    /// account backend naming a class the network config does not define, or a scope naming no member).
    pub fn oper_grant_refused(nick: &str, user: &str, host: &str, why: &str) -> String {
        format!("Operator grant for {nick} ({user}@{host}) refused: {why}")
    }

    /// ircu3: a user's replicated operator status ended (`MODE -o`, its `OPER` class removed from the network
    /// config). IRCu has no such notice; it is `SNO_REMOTECONNEXIT`, for this server's users and others'.
    pub fn no_longer_operator(nick: &str, user: &str, host: &str, server: &str) -> String {
        format!("{nick} ({user}@{host}) is no longer operator <{server}>")
    }

    /// IRCu `do_kill` (`SNO_OPERKILL`, `SNO_SERVKILL` for a server): `Received KILL message for <victim> from <killer>
    /// Path: <host>!<killer> <reason>`; `victim` is `nick[user@ip]` for this server's client
    /// (`get_client_name(SHOW_IP)`), else the nick, and `reason` is in parentheses already (`mo_kill`). For an
    /// operator `host` is its host; for a server, the link the kill came over (`killer` then being the server's own
    /// path).
    pub fn received_kill(victim: &str, killer: &str, host: &str, reason: &str) -> String {
        format!("Received KILL message for {victim} from {killer} Path: {host}!{killer} {reason}")
    }

    /// IRCu `exit_client` for an operator's SQUIT (`SNO_OLDSNO`): `Local SQUIT by <nick> [<server>]:`.
    pub fn local_squit(nick: &str, server: &str) -> String {
        format!("Local SQUIT by {nick} [{server}]:")
    }

    /// IRCu `mo_rehash` (`SNO_OLDSNO`): `<nick> is rehashing Server config file`.
    pub fn rehashing(nick: &str) -> String {
        format!("{nick} is rehashing Server config file")
    }

    /// IRCu `server_restart` (`SNO_OLDSNO`): `Restarting server: <message>`.
    pub fn restarting(message: &str) -> String {
        format!("Restarting server: {message}")
    }

    /// IRCu `server_estab`/`m_server` (`SNO_NETWORK`): `Net junction: <here> <server>`: `server` became shown (its
    /// users are seen here again).
    pub fn net_junction(me: &str, server: &str) -> String {
        format!("Net junction: {me} {server}")
    }

    /// IRCu `exit_client` (`SNO_NETWORK`): `Net break: <up> <server> (<comment>)`. In the mesh `server` stopped being
    /// shown from `me`: the `Netsplit` that ends a soft split removed its users (a server only lagging, or cut off
    /// for less than that, gives none); there is no SQUIT comment.
    pub fn net_break(me: &str, server: &str) -> String {
        format!("Net break: {me} {server} (no longer visible)")
    }

    /// No IRCu counterpart (`SNO_NETWORK`): messages held for `server`, cut off by a soft split (its users stay shown
    /// until the heal), reached the hold cap of `cap_bytes`, and the oldest are being dropped.
    pub fn held_messages_dropped(server: &str, cap_bytes: u64) -> String {
        format!(
            "Messages held for {server} reached {} MiB: dropping the oldest until the link heals or the server \
             splits (msg_hold_max_bytes)",
            cap_bytes / (1024 * 1024)
        )
    }

    /// IRCu `exit_client` (`SNO_NETWORK`) for a P10 server: `Net break: <uplink> <server> (<reason>)`.
    pub fn p10_net_break(uplink: &str, server: &str, reason: &str) -> String {
        format!("Net break: {uplink} {server} ({reason})")
    }

    /// IRCu `server_estab` (`SNO_OLDSNO`): the handshake of a link of this node completed (the peer's Hello was
    /// accepted).
    pub fn link_established(server: &str) -> String {
        format!("Link with {server} established.")
    }

    /// ircu3 (`SNO_MESH`): the handshake details of a link that was just established: the protocol version it speaks,
    /// the peer's active rules version, and whether the peer is ready or still joining.
    pub fn link_handshake(server: &str, protocol: u16, rules: u16, ready: bool) -> String {
        let state = if ready { "ready" } else { "joining" };
        format!(
            "Handshake with {server} complete: protocol {protocol}, rules {rules}, {server} is {state}."
        )
    }

    /// ircu3 (`SNO_NETWORK`): a link of this node was refused or closed before its handshake completed.
    pub fn link_refused(server: &str, reason: &str) -> String {
        format!("Link with {server} refused: {reason}.")
    }

    /// ircu3 (`SNO_NETWORK`): an established link of this node went down, with the reason this server closed it
    /// for (none when the connection was reported gone).
    pub fn link_closed(server: &str, reason: Option<&str>) -> String {
        match reason {
            Some(reason) => format!("Link with {server} closed: {reason}."),
            None => format!("Link with {server} closed."),
        }
    }

    /// ircu3 (`SNO_NETWORK`, the mesh's counterpart of IRCu's `Completed net.burst from <server>.`): this server holds
    /// everything `server` held when their link was established: `events` it lacked then, `ms` after the handshake.
    pub fn synced_from(server: &str, events: u64, ms: u64) -> String {
        format!(
            "Synced from {server}: {} in {}.",
            count(events, "event"),
            secs(ms)
        )
    }

    /// ircu3 (`SNO_MESH`): `server` holds the `events` this server replayed to it at the handshake, `ms` after it.
    pub fn synced_to(server: &str, events: u64, ms: u64) -> String {
        format!(
            "{server} synced from us: {} in {}.",
            count(events, "event"),
            secs(ms)
        )
    }

    /// ircu3 (`SNO_MESH`): an established link moved to another mesh protocol version without being dropped.
    pub fn link_protocol(server: &str, protocol: u16) -> String {
        format!("Link with {server} now on protocol {protocol}.")
    }

    /// ircu3 (`SNO_NETWORK`): this server became ready (it serves clients on the network's state), `ms` after it
    /// started or stopped being ready: joined over established links to `servers` servers, or, `alone`, started on
    /// its own log as no ready server answered in time.
    pub fn server_ready(servers: u64, ms: u64, alone: bool) -> String {
        if alone {
            format!(
                "This server is ready: no ready server answered, started on its own in {}.",
                secs(ms)
            )
        } else {
            format!(
                "This server is ready: joined with {} in {}.",
                count(servers, "linked server"),
                secs(ms)
            )
        }
    }

    /// ircu3 (`SNO_NETWORK`): this server stopped being ready (it rejoins, adopts a snapshot, or halted).
    pub fn server_not_ready(reason: &str) -> String {
        format!("This server is no longer ready: {reason}.")
    }

    /// The tail of a link line after `held` lines for the same server were held back in the last `ms`.
    pub fn held_back(held: u32, ms: u64) -> String {
        format!(" ({held} more in the last {} s)", ms.div_ceil(1000))
    }

    /// `n` and `what`, plural unless one.
    fn count(n: u64, what: &str) -> String {
        if n == 1 {
            format!("1 {what}")
        } else {
            format!("{n} {what}s")
        }
    }

    /// `ms` as seconds with one decimal: `0.6 s`.
    fn secs(ms: u64) -> String {
        format!("{}.{} s", ms / 1000, ms % 1000 / 100)
    }

    /// ircu3 (`SNO_NETWORK`): a `Partition` left this branch with `servers`.
    pub fn partition(servers: &[String]) -> String {
        format!(
            "Partition: this branch continues with {}",
            servers.join(" ")
        )
    }

    /// ircu3 (`SNO_NETWORK`): a `Merge` joined branches; this one now spans `servers`.
    pub fn merge(servers: &[String]) -> String {
        format!("Merge: this branch now spans {}", servers.join(" "))
    }

    /// ircu3 (`SNO_MESH`): `server` came back with a new incarnation.
    pub fn server_restarted(server: &str) -> String {
        format!("Server {server} restarted")
    }

    /// ircu3 (`SNO_MESH`): a signed network config applied.
    pub fn network_config(version: u64, added: &[String], removed: &[String]) -> String {
        let mut s = format!("Network config version {version} applied");
        if !added.is_empty() {
            let _ = write!(s, "; members added: {}", added.join(" "));
        }
        if !removed.is_empty() {
            let _ = write!(s, "; members removed: {}", removed.join(" "));
        }
        s
    }

    /// Where the network config a [`config_changed`] notice reports came from.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ConfigSource<'a> {
        /// Applied from the log: the config event of this member (the admin API that accepted it).
        Proposed(&'a str),
        /// Adopted with a merge of split sides.
        Merge,
        /// Applied without its event at hand (a snapshot, a rebuild).
        Applied,
    }

    /// ircu3 (`SNO_NETWORK`; with a dangerous change also `SNO_OLDSNO`): the network config this server applies
    /// changed. `Network config version <v> applied (head <head12>, proposed at <member>): <n> changes`, `adopted at
    /// merge (head <head12>)` for a merge; with dangerous changes `, DANGER: <first>` and `, +<k> more`.
    pub fn config_changed(
        version: u64,
        source: ConfigSource<'_>,
        head: &str,
        changes: usize,
        dangers: &[&str],
    ) -> String {
        let mut s = match source {
            ConfigSource::Proposed(at) => {
                format!("Network config version {version} applied (head {head}, proposed at {at})")
            }
            ConfigSource::Merge => {
                format!("Network config version {version} adopted at merge (head {head})")
            }
            ConfigSource::Applied => {
                format!("Network config version {version} applied (head {head})")
            }
        };
        let plural = if changes == 1 { "" } else { "s" };
        let _ = write!(s, ": {changes} change{plural}");
        if let Some(first) = dangers.first() {
            let _ = write!(s, ", DANGER: {first}");
            if dangers.len() > 1 {
                let _ = write!(s, ", +{} more", dangers.len() - 1);
            }
        }
        s
    }

    /// ircu3 (`SNO_OLDSNO`): this server refused a network config another member applied, and is now out of step.
    pub fn config_refused(version: u64, at: &str, reason: &str) -> String {
        format!("Network config version {version} proposed at {at} not applied: {reason}")
    }

    /// ircu3 (`SNO_OLDSNO`): this server halted rather than adopt the network config its log holds.
    pub fn config_halted(version: u64, head: &str, reason: &str) -> String {
        format!("Network config version {version} (head {head}) not applied: halted: {reason}")
    }

    /// ircu3 (`SNO_NETWORK`, with the other network events): rules version `version` became active.
    pub fn rules_activated(version: u16) -> String {
        format!("Network rules version {version} activated")
    }

    /// ircu3 (`SNO_NETWORK`, `reload_notices`): `server` completed a hot reload to `build` after a freeze of
    /// `freeze_ms` (hot-reload.md "Server notice").
    pub fn hot_reloaded(server: &str, build: &str, freeze_ms: u64) -> String {
        format!("{server} hot reloaded ({build}, frozen {freeze_ms} ms)")
    }

    /// ircu3 (`SNO_THROTTLE`, which IRCu defines without a sender): IRCu's IP registry refused a connection.
    pub fn throttled(ip: &str) -> String {
        format!("Throttled connection from {ip}")
    }

    /// IRCu `auth_dns_callback` (`SNO_IPMISMATCH`): `IP# Mismatch: <ip> != <name>[<first forward address>]`.
    pub fn ip_mismatch(ip: &str, name: &str, forward: &str) -> String {
        format!("IP# Mismatch: {ip} != {name}[{forward}]")
    }
}

#[cfg(test)]
mod tests;
