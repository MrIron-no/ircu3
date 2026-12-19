//! Remote operator queries: what one server asks another over the opaque query frames
//! (`Input::Query` → `Output::Query`, answered with `Input::QueryReply`), for IRCu's `hunt_server_cmd` forms that
//! reach another server: `STATS <query> <server>`, `TRACE <target>` and `CONNECT <server> <port> <remote>`, and
//! `WHOIS <server> <nick>` and the `<server>` forms of TIME, VERSION, ADMIN, INFO, MOTD and LUSERS.
//!
//! **Encoding.** A payload is [`MAGIC`] followed by the MessagePack (`rmp_serde`, named fields) of a [`RemoteRequest`]
//! or a [`RemoteReply`]. A payload without the magic, or one that does not decode, is not ours: the server passes it
//! up to its host untouched (other users of the frames, tests). A request names the asker by session (its nick and,
//! from the replicated state, its operator status are looked up by the answering server) and carries the nick the
//! replies address; the reply is the IRC lines the answering server would send its own client, already formatted
//! with its name as prefix and the asker's nick as target, so the querying server forwards them verbatim.
//!
//! Builds before also had `Gline` and `Jupe` requests (local G-lines and jupes of another server, now
//! removed): such a request from an older server does not decode here, so it is passed up unanswered and its asker
//! gets the timeout's `402`. Likewise a `Whois` or `Server` request reaching a server built before the remote
//! forms is passed up there unanswered, and its asker gets the timeout's `402`.

use ircu3_core::ids::SessionId;
use serde::{Deserialize, Serialize};

/// Leading bytes of every payload of this protocol (name and version).
pub const MAGIC: &[u8] = b"ircu3-remote/1\0";

/// A remote request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RemoteRequest {
    /// `STATS <query> <server> [<param>]` (`m_stats`): the querying server has done the operator and `HIS_STATS_*`
    /// checks.
    Stats {
        session: SessionId,
        nick: String,
        query: String,
        param: Option<String>,
    },
    /// `TRACE <target>` aimed at this server (`do_trace`).
    Trace {
        session: SessionId,
        nick: String,
        target: String,
    },
    /// `CONNECT <server> <port> <remote>` (`mo_connect`'s remote form): this server dials `server`.
    Connect {
        session: SessionId,
        nick: String,
        server: String,
        port: Option<String>,
    },
    /// `WHOIS <server> <nick>[,<nick>…]` aimed at this server (`ms_whois`): `list` is the nick list.
    Whois {
        session: SessionId,
        nick: String,
        list: String,
    },
    /// One of IRCu's other `hunt_server_cmd` queries aimed at this server.
    Server {
        session: SessionId,
        nick: String,
        query: ServerQuery,
    },
    /// p10-border.md §4.5,: a query aimed at the P10 server `server`, sent to the P10 border, which
    /// asks the peer from the asker's numnick and answers with the numerics the peer sends back. A build without
    /// this variant passes it up unanswered: its asker gets the timeout's `402`.
    P10 {
        session: SessionId,
        nick: String,
        server: String,
        query: P10Query,
    },
    /// A registration check (p10-border.md "Registration checks"): check `key` of the
    /// asking server for the P10 server `server`, sent to the P10 border, which relays `query` as
    /// `XQ <server> iauth:<token> :<query>` and acknowledges with an [`IauthAck`]. The P10 server's `XR` replies
    /// come back as [`RemoteRequest::IauthReply`] queries from the border. A build without this variant passes it up
    /// unanswered: the check is unreachable once the query times out.
    Iauth {
        key: u64,
        server: String,
        query: String,
    },
    /// The border relays the `XR` text of registration check `key` to the server that asked
    /// ([`RemoteRequest::Iauth`]); answered with an empty [`RemoteReply`].
    IauthReply { key: u64, text: String },
    /// The asking server no longer waits for registration check `key`: the border forgets its token, and
    /// with `disconnect` (the client left before registering) tells the P10 server `DISCONNECT`, as iauthd-c PR #2's
    /// `iauth_xquery_disconnect`. Answered with an empty [`RemoteReply`].
    IauthDone { key: u64, disconnect: bool },
    /// S-lines: the asking server holds message `key` of its user `sender` to `target`,
    /// matched by an S-line with `captures` (ircu2's `sline_notify_spamfilter` data); sent to the spam filter, the
    /// service member `server` that holds the `sline` scope, which acknowledges with an [`IauthAck`] (`Sent` while it
    /// holds the scope). The verdict comes back as a [`RemoteRequest::SpamReply`] query from it. A build without this
    /// variant passes it up unanswered: the message is delivered once the query times out (the spam filter is
    /// unreachable).
    Spam {
        key: u64,
        server: String,
        sender: SessionId,
        target: SpamTarget,
        captures: String,
    },
    /// The spam filter's verdict (`YES`, `NO`) on held message `key`, to the server that asked
    /// ([`RemoteRequest::Spam`]); answered with an empty [`RemoteReply`].
    SpamReply { key: u64, text: String },
    /// The asking server no longer waits for the verdict on `key` (its sender left, or the hold timed out). Answered
    /// with an empty [`RemoteReply`].
    SpamDone { key: u64 },
    /// service-members.md: a client of the asking server authenticates, and its SASL backend is this
    /// service member (node.toml `[sasl] backend = "service"`): answered with a [`SaslVerdict`] by the service. A
    /// build without this variant passes it up unanswered: the asker fails the attempt at the query's timeout.
    Sasl { request: crate::sasl::AuthRequest },
    /// The client aborted the SASL exchange of the asking server's query `id`; answered with an empty
    /// [`RemoteReply`].
    SaslAbort { id: u64 },
    /// service-members.md §5, stealth modules: the asking server's user `sender` (`nick!user@host`,
    /// `account`, `tls` as of sending) sent `kind` `text` to `name` (`<name>@<this service's server>` as written),
    /// which is no pseudo-user. The service decides whether `name` exists: answered with a [`DirectedAck`].
    Directed {
        sender: SessionId,
        nick: String,
        user: String,
        host: String,
        account: Option<String>,
        tls: bool,
        name: String,
        kind: ircu3_node::io::MsgKind,
        text: String,
        tags: std::collections::BTreeMap<String, String>,
    },
    /// The P10 border answers a P10 user's `WHOIS` of mesh users from the replicated state; only the server a user is
    /// connected to knows its idle time, signon time and WebIRC gateway (`317`, `320`). The border asks the owning
    /// member for those of `sessions` (its users among them), answered with a [`WhoisIdleReply`]. A build without
    /// this variant passes it up unanswered: the border answers without them once its wait ends.
    WhoisIdle { sessions: Vec<SessionId> },
    /// A numeric a P10 server sent a mesh user that no query waits for (ircu2 `do_numeric` forwards any numeric to
    /// its client): the P10 border sends it to the member the user is connected to, which gives it to the client as
    /// `:<server> <code> <nick> <text>` (its Hydra primary only). `code` is already mapped as `do_numeric` maps it (a
    /// numeric below 100 becomes 1xx); `text` holds the parameters after the target, as on the wire. Answered with an
    /// empty [`RemoteReply`]. A build without this variant passes it up unanswered: the numeric is lost.
    P10Numeric {
        session: SessionId,
        server: String,
        code: u16,
        text: String,
    },
    /// SASL relayed to the P10 services (`[sasl] backend = "p10"`, p10-border.md "SASL"): step `step` of the asking
    /// server's exchange `key`, sent to the P10 border, which sends it to the services server of the P10 network
    /// config (`sasl.server`) as `XQ <server> sasl:<cookie> :SASL …` and acknowledges with an [`IauthAck`]
    /// (`Unreachable`: no such server linked, or no exchange `key`). The services' replies come back as
    /// [`RemoteRequest::SaslRelayReply`] queries from the border. A build without this variant passes it up
    /// unanswered: the step is lost once the query times out.
    SaslRelay { key: u64, step: SaslRelayStep },
    /// The border relays the services' `XR` text for exchange `key` to the server that asked
    /// ([`RemoteRequest::SaslRelay`]); answered with an empty [`RemoteReply`].
    SaslRelayReply { key: u64, text: String },
    /// The border can no longer reach the services for exchange `key` (the link or the services server went); the
    /// client is told the login server is disconnected. Answered with an empty [`RemoteReply`].
    SaslRelayLost { key: u64 },
    /// The asking server ended exchange `key` (aborted, timed out, the client left): the border forgets its cookie.
    /// Answered with an empty [`RemoteReply`].
    SaslRelayDone { key: u64 },
    /// Whether the border can relay SASL now, and with which mechanisms and timeout: answered with a
    /// [`SaslRelayStatus`].
    SaslRelayInfo,
    /// A service member's `XQUERY` (ircu2's `m_xquery.c`, scope `query.xquery`): query `key` of the asking member
    /// for the server `server`, with the asker's `routing`. Sent to the P10 border when `server` is a P10 server (it
    /// relays `XQ <server> service:<token> :<query>`), else to the service member `server` itself, which hands it to
    /// its service. Acknowledged with an [`IauthAck`] (`Unreachable`: the server is not linked, or the asker lacks
    /// the scope). The `XREPLY` lines come back as [`RemoteRequest::XReply`] queries. A build without this variant
    /// passes it up unanswered: the asker fails the query once it times out.
    XQuery {
        key: u64,
        server: String,
        routing: String,
        query: String,
    },
    /// One `XREPLY` line to the asker of an [`RemoteRequest::XQuery`]: `server` is the server that answers (the P10
    /// server, relayed by the border, or the service member itself), `routing` the asker's. Answered with an empty
    /// [`RemoteReply`].
    XReply {
        server: String,
        routing: String,
        text: String,
    },
    /// The asking member no longer waits for its relayed `XQUERY` `key`: the border forgets its token. Answered with
    /// an empty [`RemoteReply`].
    XQueryDone { key: u64 },
    /// A service member's account lookup (scope `account.lookup`): the account named `name` in the network's policy
    /// backend (cservice-api's `GET /irc/v1/account/{name}`). Sent to a linked member whose host has a policy backend
    /// (`ServerConfig::account_lookup`), which asks it and answers with an [`AccountLookupReply`]; a member without one
    /// answers `NoBackend` at once. A build without this variant passes it up unanswered: the asker tries the next
    /// member once the query times out.
    AccountLookup { name: String },
}

/// What a policy backend says of an account name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountLookupResult {
    /// The account exists: its name as the backend spells it, and its id.
    Found { name: String, id: u64 },
    /// No such account.
    NotFound,
    /// The backend could not answer (no backend reachable, a transport error, a timeout, an invalid answer).
    Unavailable(String),
}

/// The answer to a [`RemoteRequest::AccountLookup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccountLookupReply {
    /// The backend's answer.
    Result(AccountLookupResult),
    /// This member has no policy backend: ask another.
    NoBackend,
}

impl AccountLookupReply {
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// `None`: not an answer of this protocol.
    pub fn decode(payload: &[u8]) -> Option<AccountLookupReply> {
        decode(payload)
    }
}

/// One step of a relayed SASL exchange ([`RemoteRequest::SaslRelay`]).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SaslRelayStep {
    /// The exchange starts: the client's mechanism (as written), address and certificate fingerprint, and its session
    /// once registered (ircu2's `m_sasl` names a registered user by numnick).
    Start {
        mechanism: String,
        ip: String,
        cert_sha256: Option<String>,
        session: Option<SessionId>,
    },
    /// An `AUTHENTICATE` parameter of the exchange, as the client sent it.
    Data { data: String },
}

impl std::fmt::Debug for SaslRelayStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SaslRelayStep::Start {
                mechanism,
                ip,
                cert_sha256,
                session,
            } => f
                .debug_struct("Start")
                .field("mechanism", mechanism)
                .field("ip", ip)
                .field("cert_sha256", cert_sha256)
                .field("session", session)
                .finish(),
            // A PLAIN response holds the password.
            SaslRelayStep::Data { .. } => f.write_str("Data { data: <redacted> }"),
        }
    }
}

/// The border's answer to [`RemoteRequest::SaslRelayInfo`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaslRelayStatus {
    /// A services server is configured (`sasl.server`, `sasl.mechanisms`) and linked, past its burst.
    pub available: bool,
    /// `sasl.mechanisms`, normalized (`crate::sasl_relay::normalize_mechanisms`).
    pub mechanisms: String,
    /// `sasl.timeout` in seconds.
    pub timeout_secs: u64,
}

impl Default for SaslRelayStatus {
    fn default() -> SaslRelayStatus {
        SaslRelayStatus {
            available: false,
            mechanisms: String::new(),
            timeout_secs: crate::sasl_relay::DEFAULT_TIMEOUT_SECS,
        }
    }
}

impl SaslRelayStatus {
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// `None`: not an answer of this protocol.
    pub fn decode(payload: &[u8]) -> Option<SaslRelayStatus> {
        decode(payload)
    }
}

/// One user's connection details in a [`WhoisIdleReply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoisIdle {
    pub session: SessionId,
    /// Seconds since the user's last activity.
    pub idle: i64,
    /// When the user connected, in Unix seconds.
    pub signon: i64,
    /// The user came through a WebIRC gateway: `Some` with the `[[webirc]]` block's description, if it has one.
    pub webirc: Option<Option<String>>,
}

/// The answer to a [`RemoteRequest::WhoisIdle`]: the asked users that are registered clients of the answering
/// server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoisIdleReply {
    pub users: Vec<WhoisIdle>,
}

impl WhoisIdleReply {
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// `None`: not an answer of this protocol.
    pub fn decode(payload: &[u8]) -> Option<WhoisIdleReply> {
        decode(payload)
    }
}

/// A service member's answer to a [`RemoteRequest::Directed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DirectedAck {
    /// The name exists; the service took the message.
    Delivered,
    /// No such name: the sender gets `401`.
    NoSuchName,
}

impl DirectedAck {
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// `None`: not an answer of this protocol.
    pub fn decode(payload: &[u8]) -> Option<DirectedAck> {
        decode(payload)
    }
}

/// The target of a held message ([`RemoteRequest::Spam`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpamTarget {
    /// A user.
    User(SessionId),
    /// A channel: its display name.
    Channel(String),
}

/// A service member's verdict on a [`RemoteRequest::Sasl`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SaslVerdict {
    /// Logged in to `account` (its id and flags, ircu2 `acc_id` and `acc_flags`, as the service knows them; 0 for
    /// none).
    Success {
        account: String,
        account_id: u64,
        account_flags: u64,
    },
    /// Wrong credentials, unknown account, or anything else that is not a login.
    Failure,
}

impl SaslVerdict {
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// `None`: not a verdict of this protocol.
    pub fn decode(payload: &[u8]) -> Option<SaslVerdict> {
        decode(payload)
    }
}

/// The border's answer to [`RemoteRequest::Iauth`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IauthAck {
    /// `XQ` went out to the P10 server.
    Sent,
    /// The border cannot ask it (no registered link, no such P10 server, too many checks waiting).
    Unreachable,
}

impl IauthAck {
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// `None`: not an acknowledgement of this protocol.
    pub fn decode(payload: &[u8]) -> Option<IauthAck> {
        decode(payload)
    }
}

/// The queries of [`RemoteRequest::P10`]: what ircu2's `hunt_server_cmd` forwards to another server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum P10Query {
    /// `WHOIS <server> <list>`: `W <YY> :<list>`.
    Whois { list: String },
    /// `STATS <query> <server> [<param>]`: `R <query> :<YY>` or `R <query> <YY> :<param>`.
    Stats {
        query: String,
        param: Option<String>,
    },
    /// The [`ServerQuery`] forms.
    Server(ServerQuery),
}

/// The queries of [`RemoteRequest::Server`], each answered by IRCu's handler for a remote user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerQuery {
    /// `TIME <server>` (`m_time`).
    Time,
    /// `VERSION <server>` (`m_version`).
    Version,
    /// `ADMIN <server>` (`ms_admin`).
    Admin,
    /// `INFO <server>` (`ms_info`).
    Info,
    /// `MOTD <server>` (`m_motd`).
    Motd,
    /// `LUSERS <mask> <server>` (`ms_lusers`).
    Lusers,
    /// `LINKS <server> <mask>` (`ms_links`).
    Links { mask: String },
    /// `WHOWAS <nick>[,…] <count> <server>` (`m_whowas` for a remote user: at most 20 entries).
    Whowas { list: String, count: String },
    /// An operator's `PING <origin> <server>` (`mo_ping`, answered by `ms_ping`): `PONG <server> :<origin>`.
    Ping { origin: String },
    /// An operator's `NAMES [-D] <channel>[,…] <server>` (`m_names` through `hunt_server_cmd`, `MustBeOper`).
    Names { list: String, delayed: bool },
}

/// The answer to a [`RemoteRequest`]: IRC lines without line endings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteReply {
    pub lines: Vec<String>,
}

fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    // Serializing these plain structs to a Vec cannot fail.
    out.extend(rmp_serde::to_vec_named(value).unwrap_or_default());
    out
}

fn decode<T: for<'de> Deserialize<'de>>(payload: &[u8]) -> Option<T> {
    rmp_serde::from_slice(payload.strip_prefix(MAGIC)?).ok()
}

impl RemoteRequest {
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// `None`: not a request of this protocol.
    pub fn decode(payload: &[u8]) -> Option<RemoteRequest> {
        decode(payload)
    }
}

impl RemoteReply {
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// `None`: not a reply of this protocol.
    pub fn decode(payload: &[u8]) -> Option<RemoteReply> {
        decode(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One request of every variant (and every `ServerQuery`), in declaration order.
    fn all_requests() -> Vec<RemoteRequest> {
        let s = SessionId(7);
        let nick = || "op".to_string();
        let mut all = vec![
            RemoteRequest::Stats {
                session: s,
                nick: nick(),
                query: "u".into(),
                param: Some("p".into()),
            },
            RemoteRequest::Trace {
                session: s,
                nick: nick(),
                target: "hub2".into(),
            },
            RemoteRequest::Connect {
                session: s,
                nick: nick(),
                server: "hub3".into(),
                port: Some("7000".into()),
            },
            RemoteRequest::Whois {
                session: s,
                nick: nick(),
                list: "far,near".into(),
            },
        ];
        for query in [
            ServerQuery::Time,
            ServerQuery::Version,
            ServerQuery::Admin,
            ServerQuery::Info,
            ServerQuery::Motd,
            ServerQuery::Lusers,
            ServerQuery::Links {
                mask: "*.net".into(),
            },
            ServerQuery::Whowas {
                list: "bob".into(),
                count: "2".into(),
            },
            ServerQuery::Ping {
                origin: "tok".into(),
            },
            ServerQuery::Names {
                list: "#c".into(),
                delayed: true,
            },
        ] {
            all.push(RemoteRequest::Server {
                session: s,
                nick: nick(),
                query,
            });
        }
        all
    }

    /// Frozen payloads of `all_requests()` and of a reply: the remote query protocol travels between servers of
    /// different builds in a network (query frames), so it is frozen. A new
    /// request is a new variant at the end (an older server passes it up unanswered, its asker gets `402`).
    const RELEASED_REQUEST_PAYLOADS: [&str; 14] = [
        "69726375332d72656d6f74652f310081a5537461747384a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a57175657279a175a5706172616da170",
        "69726375332d72656d6f74652f310081a5547261636583a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a6746172676574a468756232",
        "69726375332d72656d6f74652f310081a7436f6e6e65637484a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a6736572766572a468756233a4706f7274a437303030",
        "69726375332d72656d6f74652f310081a557686f697383a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a46c697374a86661722c6e656172",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a57175657279a454696d65",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a57175657279a756657273696f6e",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a57175657279a541646d696e",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a57175657279a4496e666f",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a57175657279a44d6f7464",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a57175657279a64c7573657273",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a5717565727981a54c696e6b7381a46d61736ba52a2e6e6574",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a5717565727981a657686f77617382a46c697374a3626f62a5636f756e74a132",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a5717565727981a450696e6781a66f726967696ea3746f6b",
        "69726375332d72656d6f74652f310081a653657276657283a773657373696f6ec41000000000000000000000000000000007a46e69636ba26f70a5717565727981a54e616d657382a46c697374a22363a764656c61796564c3",
    ];
    const RELEASED_REPLY_PAYLOAD: &str = "69726375332d72656d6f74652f310081a56c696e657391d9253a683220323432206f70203a536572766572205570203020646179732c20303a30303a3031";

    #[test]
    fn released_payloads_are_frozen() {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let unhex = |s: &str| -> Vec<u8> {
            (0..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
                .collect()
        };
        let all = all_requests();
        let actual: Vec<String> = all.iter().map(|r| hex(&r.encode())).collect();
        assert_eq!(
            actual, RELEASED_REQUEST_PAYLOADS,
            "remote request encodings changed"
        );
        for (req, golden) in all.iter().zip(RELEASED_REQUEST_PAYLOADS) {
            assert_eq!(RemoteRequest::decode(&unhex(golden)).as_ref(), Some(req));
        }
        let reply = RemoteReply {
            lines: vec![":h2 242 op :Server Up 0 days, 0:00:01".into()],
        };
        assert_eq!(hex(&reply.encode()), RELEASED_REPLY_PAYLOAD);
        assert_eq!(
            RemoteReply::decode(&unhex(RELEASED_REPLY_PAYLOAD)),
            Some(reply)
        );
    }

    /// The relayed SASL messages round-trip; a response chunk never shows in `Debug` (it may hold a password).
    #[test]
    fn sasl_relay_messages_round_trip() {
        for req in [
            RemoteRequest::SaslRelay {
                key: 5,
                step: SaslRelayStep::Start {
                    mechanism: "PLAIN".into(),
                    ip: "192.0.2.1".into(),
                    cert_sha256: Some("ab".repeat(32)),
                    session: Some(SessionId(9)),
                },
            },
            RemoteRequest::SaslRelay {
                key: 5,
                step: SaslRelayStep::Data {
                    data: "AGFsaWNlAHNlY3JldA==".into(),
                },
            },
            RemoteRequest::SaslRelayReply {
                key: 5,
                text: "SASL +".into(),
            },
            RemoteRequest::SaslRelayLost { key: 5 },
            RemoteRequest::SaslRelayDone { key: 5 },
            RemoteRequest::SaslRelayInfo,
        ] {
            assert_eq!(RemoteRequest::decode(&req.encode()), Some(req.clone()));
            assert!(!format!("{req:?}").contains("AGFs"), "{req:?}");
        }
        let status = SaslRelayStatus {
            available: true,
            mechanisms: "PLAIN,EXTERNAL".into(),
            timeout_secs: 30,
        };
        assert_eq!(SaslRelayStatus::decode(&status.encode()), Some(status));
        assert_eq!(
            SaslRelayStatus::decode(&RemoteReply::default().encode()),
            None
        );
    }

    #[test]
    fn requests_and_replies_round_trip_and_foreign_payloads_are_refused() {
        let req = RemoteRequest::Stats {
            session: SessionId(7),
            nick: "op".into(),
            query: "u".into(),
            param: None,
        };
        let bytes = req.encode();
        assert!(bytes.starts_with(MAGIC));
        assert_eq!(RemoteRequest::decode(&bytes), Some(req));
        for req in [
            RemoteRequest::Whois {
                session: SessionId(7),
                nick: "op".into(),
                list: "far,near".into(),
            },
            RemoteRequest::Server {
                session: SessionId(7),
                nick: "op".into(),
                query: ServerQuery::Lusers,
            },
            RemoteRequest::P10 {
                session: SessionId(7),
                nick: "op".into(),
                server: "services.testnet".into(),
                query: P10Query::Whois { list: "X".into() },
            },
        ] {
            assert_eq!(RemoteRequest::decode(&req.encode()), Some(req));
        }
        let reply = RemoteReply {
            lines: vec![":h2 242 op :Server Up 0 days, 0:00:01".into()],
        };
        assert_eq!(RemoteReply::decode(&reply.encode()), Some(reply));
        for req in [
            RemoteRequest::Iauth {
                key: 1,
                server: "ccontrol.testnet".into(),
                query: "CHECK a ~b 1.2.3.4 h * :r n".into(),
            },
            RemoteRequest::IauthReply {
                key: 1,
                text: "NO limit".into(),
            },
            RemoteRequest::IauthDone {
                key: 1,
                disconnect: true,
            },
        ] {
            assert_eq!(RemoteRequest::decode(&req.encode()), Some(req));
        }
        for req in [
            RemoteRequest::Spam {
                key: 2,
                server: "spamfilter.testnet".into(),
                sender: SessionId(7),
                target: SpamTarget::User(SessionId(8)),
                captures: "a b".into(),
            },
            RemoteRequest::Spam {
                key: 3,
                server: "spamfilter.testnet".into(),
                sender: SessionId(7),
                target: SpamTarget::Channel("#Chan".into()),
                captures: String::new(),
            },
            RemoteRequest::SpamReply {
                key: 2,
                text: "YES".into(),
            },
            RemoteRequest::SpamDone { key: 2 },
        ] {
            assert_eq!(RemoteRequest::decode(&req.encode()), Some(req));
        }
        for ack in [IauthAck::Sent, IauthAck::Unreachable] {
            assert_eq!(IauthAck::decode(&ack.encode()), Some(ack));
        }
        assert_eq!(IauthAck::decode(&RemoteReply::default().encode()), None);
        assert_eq!(RemoteRequest::decode(b"whois bob"), None);
        assert_eq!(RemoteRequest::decode(MAGIC), None);
        assert_eq!(
            RemoteReply::decode(&RemoteRequest::decode(b"").map_or(vec![], |r| r.encode())),
            None
        );
    }
}
