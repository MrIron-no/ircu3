//! `ServerConfig`: the client-facing settings of a [`crate::server::Server`].

use serde::{Deserialize, Serialize};

use crate::ipcheck::IpCheckConfig;
use crate::lookup::LookupConfig;
use crate::oper::OperBlock;

/// Software version shown in `002`/`004`/`351`: the build's version string (`ircu3_version`), the one the admin API
/// and the mesh topology report.
pub const DEFAULT_VERSION: &str = ircu3_version::VERSION;
/// Default `003` creation text.
pub const DEFAULT_CREATED: &str = "at startup";
/// The periodic sweep runs this often.
pub const DEFAULT_SWEEP_INTERVAL_MS: u64 = 1_000;
/// View flushes are deferred at most this long while the node is settling.
pub const DEFAULT_SETTLE_DEFER_MS: u64 = 5_000;
/// A client whose own session is missing from the state is closed after this long.
pub const DEFAULT_GHOST_CLOSE_MS: u64 = 10_000;
/// Messages (PRIVMSG/NOTICE/TAGMSG, per target) a client may send in a burst, with [`ServerConfig::msg_rate_limit`].
pub const DEFAULT_MSG_BURST: u32 = 20;
/// One message credit is regained this often, up to the burst.
pub const DEFAULT_MSG_REFILL_MS: u64 = 500;
/// Most deliveries held while view flushes are deferred; beyond it the oldest is dropped.
pub const DEFAULT_MAX_QUEUED_DELIVERIES: usize = 10_000;
/// IRCu `CLIENT_FLOOD`: unprocessed message-body bytes a client may have queued.
pub const DEFAULT_CLIENT_FLOOD: usize = 1024;
/// IRCu `CLIENT_TAG_FLOOD`: unprocessed tag-section bytes a client may have queued (0: no limit).
pub const DEFAULT_CLIENT_TAG_FLOOD: usize = 8192;
/// Hydra attach attempts one account may make on this server in a burst.
pub const DEFAULT_HYDRA_ATTACH_BURST: u32 = 5;
/// One Hydra attach attempt is regained this often, up to the burst.
pub const DEFAULT_HYDRA_ATTACH_REFILL_MS: u64 = 12_000;

/// What happens to a client whose receive queue goes over its class's `maxflood` (`[flood] overflow`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FloodOverflow {
    /// ircu3's default (a deviation from IRCu): stop reading the client's socket until its
    /// receive queue drains to half the limit; `Excess Flood` only after [`FloodConfig::throttle_max_secs`] of
    /// continuous throttle, past the hard byte cap ([`crate::flood::hard_cap`]), or past the throttle caps
    /// ([`FloodConfig::max_throttled_per_ip`], [`FloodConfig::max_throttled_percent`]).
    #[default]
    Throttle,
    /// IRCu: close the client with `Excess Flood` at once (`s_bsd.c` `read_packet`).
    Kill,
}

/// IRCu's client flood protection (see [`crate::flood`]), with ircu3's throttle instead of the kill by default.
/// [`FloodConfig::IRCU`] is IRCu's behaviour exactly; [`FloodConfig::DEFAULT`] (the [`Default`]) throttles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloodConfig {
    /// IRCu `CLIENT_FLOOD`: the receive-queue limit (`maxflood`) of the default class, and the threshold of IRCu's
    /// `ExemptThrottle`: a class whose `maxflood` exceeds it has no input lag (`s_bsd.c` 714-727).
    pub client_flood: usize,
    /// IRCu `CLIENT_TAG_FLOOD`: the limit of unprocessed tag-section bytes; 0 disables the tag limit.
    pub client_tag_flood: usize,
    /// IRCu's input lag: each line adds penalty seconds and a client's lines wait while it is 10 seconds ahead. Off
    /// processes every line at once (as an IRCu class whose `maxflood` exceeds `CLIENT_FLOOD`); the receive-queue
    /// limits still apply.
    pub client_throttle: bool,
    /// Operators skip the input lag entirely (operator lag exemption of before). Off (IRCu, `parse.c` 985): an
    /// operator is charged for every command but those IRCu's table leaves without `MFLG_SLOW`
    /// ([`crate::flood::oper_uncharged`]).
    #[serde(default)]
    pub oper_lag_exempt: bool,
    /// Over the receive-queue limit: throttle (default) or IRCu's kill.
    #[serde(default)]
    pub overflow: FloodOverflow,
    /// A client throttled this long without a break is closed `Excess Flood`.
    #[serde(default = "default_throttle_max_secs")]
    pub throttle_max_secs: u64,
    /// Throttled connections allowed at once per IP address (IPv6: per /64); one more is closed `Excess Flood`.
    #[serde(default = "default_max_throttled_per_ip")]
    pub max_throttled_per_ip: u32,
    /// Throttled connections allowed at once, in percent of [`FloodConfig::max_clients`] (at least one); one more is
    /// closed `Excess Flood`.
    #[serde(default = "default_max_throttled_percent")]
    pub max_throttled_percent: u32,
    /// The server's client capacity (the host's `max_clients`), the base of `max_throttled_percent`.
    #[serde(default = "default_max_clients")]
    pub max_clients: usize,
    /// Hydra: a primary promoted less than this long ago that overflows its SendQ quits instead of handing the
    /// session off again (a session hands off for SendQ at most once per window).
    #[serde(default = "default_sendq_handoff_window_secs")]
    pub sendq_handoff_window_secs: u64,
}

/// Default [`FloodConfig::sendq_handoff_window_secs`]: ten minutes.
pub const DEFAULT_SENDQ_HANDOFF_WINDOW_SECS: u64 = 600;

fn default_sendq_handoff_window_secs() -> u64 {
    DEFAULT_SENDQ_HANDOFF_WINDOW_SECS
}

/// Default [`FloodConfig::throttle_max_secs`].
pub const DEFAULT_THROTTLE_MAX_SECS: u64 = 300;
/// Default [`FloodConfig::max_throttled_per_ip`].
pub const DEFAULT_MAX_THROTTLED_PER_IP: u32 = 2;
/// Default [`FloodConfig::max_throttled_percent`].
pub const DEFAULT_MAX_THROTTLED_PERCENT: u32 = 5;
/// Default [`FloodConfig::max_clients`] (the ircd's default client capacity).
pub const DEFAULT_MAX_CLIENTS: usize = 4096;

fn default_throttle_max_secs() -> u64 {
    DEFAULT_THROTTLE_MAX_SECS
}

fn default_max_throttled_per_ip() -> u32 {
    DEFAULT_MAX_THROTTLED_PER_IP
}

fn default_max_throttled_percent() -> u32 {
    DEFAULT_MAX_THROTTLED_PERCENT
}

fn default_max_clients() -> usize {
    DEFAULT_MAX_CLIENTS
}

impl FloodConfig {
    /// ircu3's defaults: IRCu's limits, with the throttle instead of the kill.
    pub const DEFAULT: FloodConfig = FloodConfig {
        client_flood: DEFAULT_CLIENT_FLOOD,
        client_tag_flood: DEFAULT_CLIENT_TAG_FLOOD,
        client_throttle: true,
        oper_lag_exempt: false,
        overflow: FloodOverflow::Throttle,
        throttle_max_secs: DEFAULT_THROTTLE_MAX_SECS,
        max_throttled_per_ip: DEFAULT_MAX_THROTTLED_PER_IP,
        max_throttled_percent: DEFAULT_MAX_THROTTLED_PERCENT,
        max_clients: DEFAULT_MAX_CLIENTS,
        sendq_handoff_window_secs: DEFAULT_SENDQ_HANDOFF_WINDOW_SECS,
    };

    /// IRCu exactly: over the limit is `Excess Flood` at once.
    pub const IRCU: FloodConfig = FloodConfig {
        overflow: FloodOverflow::Kill,
        ..FloodConfig::DEFAULT
    };

    /// The most throttled connections at once: `max_throttled_percent` of `max_clients`, at least one.
    pub fn max_throttled(&self) -> usize {
        let pct = usize::try_from(self.max_throttled_percent).unwrap_or(usize::MAX);
        (self.max_clients.saturating_mul(pct) / 100).max(1)
    }
}

impl Default for FloodConfig {
    fn default() -> FloodConfig {
        FloodConfig::DEFAULT
    }
}

/// The name of IRCu's built-in class (`class.c` `init_class`): the class of a client whose `[[client]]` block names
/// none (or of every client without `[[client]]` blocks). A `[[class]]` of this name replaces its values.
pub const DEFAULT_CLASS: &str = "default";
/// The default class's SendQ: 512 KiB (ircu3's `max_sendq` before classes).
pub const DEFAULT_CLASS_SENDQ: usize = 512 << 10;
/// The default class's ping frequency in seconds (ircu3's 90-second keepalive before classes); the ping timeout
/// follows after twice it, as IRCu's `check_pings`.
pub const DEFAULT_CLASS_PINGFREQ_SECS: u64 = 90;

/// One `[[class]]` (IRCu's connection class, `class.h` `struct ConnectionClass`, the `Class` block): the limits of
/// the clients a `[[client]]` block assigns to it. IRCu's `connectfreq` (server links only), `usermode` and
/// privileges are not taken. IRCu has no per-class target-change limits (`MAXTARGETS`, `TARGET_DELAY` and
/// `STARTTARGETS` are compile-time constants), so neither does ircu3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnClass {
    pub name: String,
    /// IRCu `MaxSendq`: more bytes queued for a client close it `Max sendQ exceeded`.
    pub sendq: usize,
    /// IRCu `MaxFlood` (`recvq`): the receive-queue limit (see [`FloodConfig::overflow`]); above
    /// [`FloodConfig::client_flood`] the class has no input lag (IRCu `ExemptThrottle`).
    pub maxflood: usize,
    /// IRCu `PingFreq`: a client silent this long is sent a `PING`, after twice it closed `Ping timeout`.
    pub pingfreq_secs: u64,
    /// IRCu `MaxLinks`: clients in the class on this server at once; 0 is no limit.
    pub maxlinks: u32,
}

/// The receive-side limits of a connection's class, as the connection applies them ([`crate::conn::ConnCtx`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassLimits {
    /// The class's `maxflood`.
    pub maxflood: usize,
    /// The class's ping frequency, in seconds.
    pub pingfreq_secs: u64,
}

impl ClassLimits {
    /// The built-in default class under `flood`: `maxflood` is `CLIENT_FLOOD`, the ping frequency 90 seconds.
    pub const fn default_for(flood: &FloodConfig) -> ClassLimits {
        ClassLimits {
            maxflood: flood.client_flood,
            pingfreq_secs: DEFAULT_CLASS_PINGFREQ_SECS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Client-facing server name: prefix of server lines and numerics. [`crate::server::Server::new`] and
    /// [`crate::server::Server::restore`] set it from the node's member name (`netconfig::client_server_name`: the name
    /// itself when it is a full DNS name, else `<server_name>.<network.name>`), the name every node shows it by.
    pub server_name: String,
    /// `NETWORK=` and the `001` text.
    pub network_name: String,
    pub version: String,
    /// Human-readable creation date for `003`.
    pub created: String,
    /// MOTD lines; `None` answers `422`.
    pub motd: Option<Vec<String>>,
    /// Offer SASL `PLAIN` (the node has an account backend offering it). Without `PLAIN` or `EXTERNAL` the `sasl`
    /// capability is not offered.
    #[serde(default = "default_true")]
    pub sasl_plain: bool,
    /// Offer SASL `EXTERNAL`.
    pub sasl_external: bool,
    /// service-members.md: SASL exchanges go to this service member (its name in the signed config) as
    /// directed mesh queries instead of the host's backend (node.toml `[sasl] backend = "service"`). `None` (the
    /// default): the host's backend (the policy API), as before.
    #[serde(default)]
    pub sasl_service: Option<String>,
    /// SASL relayed to the P10 services through the P10 border (node.toml `[sasl] backend = "p10"`,
    /// [`crate::sasl_relay`]): the mechanisms are the P10 network config's, and `sasl_plain`/`sasl_external` are
    /// not used. Off by default.
    #[serde(default)]
    pub sasl_p10: bool,
    /// The host has a policy backend (node.toml `[policy]`) and answers service members' account lookups
    /// ([`crate::server::ServerOutput::AccountLookup`]). Off by default: such a lookup is answered "no backend".
    #[serde(default)]
    pub account_lookup: bool,
    pub sweep_interval_ms: u64,
    pub settle_defer_ms: u64,
    pub ghost_close_ms: u64,
    /// ircu3's own message rate limit (not IRCu's, off by default): a token bucket of `msg_burst` messages per
    /// connection, one regained per `msg_refill_ms`.
    pub msg_rate_limit: bool,
    pub msg_burst: u32,
    pub msg_refill_ms: u64,
    pub max_queued_deliveries: usize,
    /// Head-in-sand server hiding (IRCu's `HIS_*` features); IRCu's defaults hide.
    pub his: HisConfig,
    pub flood: FloodConfig,
    /// IRCu's IP registry: connection throttling per address.
    pub ipcheck: IpCheckConfig,
    /// DNS and ident lookups of new connections ([`crate::lookup`]); off unless the host turns them on.
    #[serde(default)]
    pub lookup: LookupConfig,
    /// ADMIN's `257`–`259` (IRCu's `Admin` block); empty lines when not configured.
    #[serde(default)]
    pub admin: AdminInfo,
    /// IRCu's `DEFAULT_LIST_PARAM`: the filters a bare `LIST` uses (`None`: list everything). A value LIST would refuse
    /// lists everything, as IRCu recovers from a bad default.
    #[serde(default)]
    pub default_list_param: Option<String>,
    /// `[[oper]]` blocks: who may `OPER` on this server ([`crate::oper`]).
    #[serde(default)]
    pub opers: Vec<OperBlock>,
    /// IRCu's `CONNEXIT_NOTICES` (off): local clients connecting and exiting are server notices (`SNO_CONNEXIT`).
    #[serde(default)]
    pub connexit_notices: bool,
    /// ircu3 (on): a server's completed hot reload is a server notice here (`SNO_NETWORK`, `<server> hot reloaded
    /// (<build>, frozen <n> ms)`); off, this server's operators do not see it (it still replicates).
    #[serde(default = "default_true")]
    pub reload_notices: bool,
    /// IRCu's `CONFIG_OPERCMDS` (off): `OPMODE` and `CLEARMODE` answer `517` unless it is on.
    #[serde(default)]
    pub config_opercmds: bool,
    /// Hydra (hydra.md): a standby must connect from the address the session was enabled from (on by default).
    #[serde(default = "default_true")]
    pub hydra_ip_check: bool,
    /// Hydra attach attempts per account on this server: a token bucket of `hydra_attach_burst`, one regained per
    /// `hydra_attach_refill_ms`.
    #[serde(default = "default_hydra_attach_burst")]
    pub hydra_attach_burst: u32,
    #[serde(default = "default_hydra_attach_refill_ms")]
    pub hydra_attach_refill_ms: u64,
    /// Session resumption (resume.md, `undernet.org/resume`); off by default.
    #[serde(default)]
    pub resume: ResumeConfig,
    /// `[[client]]` blocks (IRCu's `Client` blocks): who may connect, and how many per address. Stored only; enforced
    /// from (generalising `max_clients_per_ip`).
    #[serde(default)]
    pub clients: Vec<ClientBlock>,
    /// `[caps]`: the IRCv3 capabilities this server offers (IRCu's `FEAT_CAP_*`, all on). Stored only; the offer
    /// honours them from.
    #[serde(default)]
    pub caps: CapToggles,
    /// `[sts]`: this server's IRCv3 STS policy. The `sts` capability is offered only with one and
    /// while the network config has `features.sts` on. `None` (no policy) by default.
    #[serde(default)]
    pub sts: Option<crate::caps::StsPolicy>,
    /// `[[class]]`s (IRCu's connection classes), named by `[[client]]` blocks; a class named [`DEFAULT_CLASS`]
    /// replaces the built-in default ([`ServerConfig::class`]).
    #[serde(default)]
    pub classes: Vec<ConnClass>,
    /// `[registration] disable_checks`: names of the signed config's registration checks this server does not run for
    /// its own clients (`crate::regcheck`). Empty by default: every check runs.
    #[serde(default)]
    pub disabled_checks: Vec<String>,
    /// `[registration] forced_nick` (off; ircu2 PR #97's iauth `f`): a registration check may force the client's
    /// nick with a `NICK <nick>` reply (`crate::regcheck`). Off, such replies are ignored.
    #[serde(default)]
    pub forced_nick: bool,
    /// The network config the server's `network.toml` describes (version 0, no admin key: the file carries
    /// neither), for `STATS N`'s on-disk column; `None` for a server without one (started from a seed and its cache).
    /// Read again by every config load, so not handed over.
    #[serde(skip)]
    pub network_file: Option<ircu3_core::netconfig::NetConfig>,
}

impl ServerConfig {
    /// The class `name` (`None`: [`DEFAULT_CLASS`]): a `[[class]]` of that name, else the built-in default (IRCu's
    /// `init_class`, with ircu3's earlier constants: SendQ 512 KiB, `maxflood` `CLIENT_FLOOD`, ping every 90 seconds,
    /// no link limit). A name no `[[class]]` has (a class removed by a REHASH) is the default too.
    pub fn class(&self, name: Option<&str>) -> ConnClass {
        self.configured_class(name)
            .cloned()
            .unwrap_or_else(|| ConnClass {
                name: DEFAULT_CLASS.to_string(),
                sendq: DEFAULT_CLASS_SENDQ,
                maxflood: self.flood.client_flood,
                pingfreq_secs: DEFAULT_CLASS_PINGFREQ_SECS,
                maxlinks: 0,
            })
    }

    /// The `[[class]]` [`ServerConfig::class`] takes, if it is not the built-in default.
    fn configured_class(&self, name: Option<&str>) -> Option<&ConnClass> {
        let name = name.unwrap_or(DEFAULT_CLASS);
        self.classes
            .iter()
            .find(|c| c.name == name)
            .or_else(|| self.classes.iter().find(|c| c.name == DEFAULT_CLASS))
    }

    /// [`ServerConfig::class`]'s receive-side limits.
    pub fn class_limits(&self, name: Option<&str>) -> ClassLimits {
        self.configured_class(name)
            .map_or(ClassLimits::default_for(&self.flood), |c| ClassLimits {
                maxflood: c.maxflood,
                pingfreq_secs: c.pingfreq_secs,
            })
    }

    /// [`ServerConfig::class`]'s SendQ.
    pub fn class_sendq(&self, name: Option<&str>) -> usize {
        self.configured_class(name)
            .map_or(DEFAULT_CLASS_SENDQ, |c| c.sendq)
    }
}

/// IRCu's `Client` block `maxlinks` default (`ircd_parser.y`: 65535).
pub const DEFAULT_CLIENT_MAXLINKS: u32 = 65_535;

/// One `[[client]]` block (IRCu's `Client` block, `ircd_parser.y` `clientblock`). Every mask is optional; `host` and
/// `ip` given as `user@…` set `username`, as IRCu. `class` names a `[[class]]` ([`ConnClass`]; none: the default
/// class); the password is an argon2id hash (`password_hash`, as `[[oper]]` and `[[webirc]]`) instead of IRCu's plain
/// text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientBlock {
    /// The connection class of matching clients (IRCu's `class`); `None`: [`DEFAULT_CLASS`].
    #[serde(default)]
    pub class: Option<String>,
    /// Ident mask (an empty mask matches clients whose ident lookup failed, as IRCu).
    pub username: Option<String>,
    /// Hostname mask (the name must resolve).
    pub host: Option<String>,
    /// IP mask (`ipmask_parse`).
    pub ip: Option<String>,
    /// argon2id PHC hash of the connection password.
    pub password_hash: Option<String>,
    /// Matching clients allowed per IP address.
    pub maxlinks: u32,
    /// Local port the client must have connected to (0: any).
    pub port: u16,
}

/// Per-node IRCv3 capability toggles (`[caps]`): IRCu's `FEAT_CAP_*` (`ircd_features.c`, all on by default), plus
/// `batch`, `multi-prefix` and `labeled-response` (not in IRCu main; on by default).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CapToggles {
    /// `FEAT_CAP_ACCOUNTNOTIFY`: `account-notify`.
    pub account_notify: bool,
    /// `FEAT_CAP_AWAYNOTIFY`: `away-notify`.
    pub away_notify: bool,
    /// `FEAT_CAP_CHGHOST`: `chghost`.
    pub chghost: bool,
    /// `FEAT_CAP_ECHOMESSAGE`: `echo-message`.
    pub echo_message: bool,
    /// `FEAT_CAP_EXTJOIN`: `extended-join`.
    pub extended_join: bool,
    /// `FEAT_CAP_INVITENOTIFY`: `invite-notify`.
    pub invite_notify: bool,
    /// `FEAT_CAP_UHNAMES`: `userhost-in-names`.
    pub userhost_in_names: bool,
    /// `FEAT_CAP_MESSAGE_TAGS`: `message-tags`.
    pub message_tags: bool,
    /// `FEAT_CAP_SERVER_TIME`: `server-time`.
    pub server_time: bool,
    /// `FEAT_CAP_ACCOUNT_TAG`: `account-tag`.
    pub account_tag: bool,
    /// `FEAT_CAP_SASL`: `sasl`.
    pub sasl: bool,
    /// `multi-prefix` (stays on).
    pub multi_prefix: bool,
    /// `FEAT_CAP_BATCH` of the labeled-response branch: `batch` (`labeled-response` and the resume replay need it).
    pub batch: bool,
    /// `labeled-response` (with `batch`; wanted on, ported in).
    pub labeled_response: bool,
}

impl CapToggles {
    /// Every capability on (IRCu's defaults and the decisions).
    pub const ALL_ON: CapToggles = CapToggles {
        account_notify: true,
        away_notify: true,
        chghost: true,
        echo_message: true,
        extended_join: true,
        invite_notify: true,
        userhost_in_names: true,
        message_tags: true,
        server_time: true,
        account_tag: true,
        sasl: true,
        multi_prefix: true,
        batch: true,
        labeled_response: true,
    };
}

impl Default for CapToggles {
    fn default() -> CapToggles {
        CapToggles::ALL_ON
    }
}

/// Session resumption (resume.md): per node, off by default (the opt-in rule; ircu2's `RESUME` is off too).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResumeConfig {
    /// Offer `undernet.org/resume`.
    pub enabled: bool,
    /// Offer it only to TLS connections, and refuse to resume a session whose old connection was not TLS (the spec's
    /// security considerations). On by default.
    pub tls_only: bool,
    /// A session with an account resumes only on a connection logged in with SASL (`FAIL RESUME SASL_FIRST`), as the
    /// same account (else `INVALID_TOKEN`).
    pub sasl_first: bool,
    /// How long a session is held after its connection was lost (ircu2's `RESUME_TIMEOUT`, 60).
    pub hold_secs: u64,
    /// How long `BRB` holds a session (the `BRB <timeout>` the client is told).
    pub brb_secs: u64,
    /// Hold the session of a resumable connection that went without `QUIT` (socket closed or failed).
    pub hold_on_disconnect: bool,
    /// With `hold_on_disconnect`: a ping timeout holds too (ircu2's `RESUME_DETACH_PINGOUT`).
    pub hold_on_ping_timeout: bool,
    /// `RESUME` attempts per connection (ircu2's `RESUME_MAX_ATTEMPTS`, 3).
    pub max_attempts: u32,
}

impl Default for ResumeConfig {
    fn default() -> ResumeConfig {
        ResumeConfig {
            enabled: false,
            tls_only: true,
            sasl_first: false,
            hold_secs: 60,
            brb_secs: 60,
            hold_on_disconnect: true,
            hold_on_ping_timeout: true,
            max_attempts: 3,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_hydra_attach_burst() -> u32 {
    DEFAULT_HYDRA_ATTACH_BURST
}

fn default_hydra_attach_refill_ms() -> u64 {
    DEFAULT_HYDRA_ATTACH_REFILL_MS
}

/// IRCu's `Admin` block (`ircd.conf`): what ADMIN shows about this server.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminInfo {
    /// `257 RPL_ADMINLOC1`: the first `Location`.
    pub location1: String,
    /// `258 RPL_ADMINLOC2`: the second `Location`.
    pub location2: String,
    /// `259 RPL_ADMINEMAIL`: `Contact`.
    pub contact: String,
}

/// Head-in-sand: what this server hides about the mesh's servers from its clients, as IRCu's `HIS_*` features
/// (`ircd_features.c`). Per node, like IRCu's features (each server's `ircd.conf`); an operator on this server
/// sees through it (`Server::his_for`). Only the features of implemented commands are modelled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HisConfig {
    /// `HIS_WHOIS_SERVERNAME`: WHOIS `312` of anyone but the client itself names [`HisConfig::servername`] and
    /// [`HisConfig::serverinfo`].
    pub whois_servername: bool,
    /// `HIS_WHO_SERVERNAME`: WHO shows [`HisConfig::servername`] as every user's server and ignores the `s` match
    /// selector.
    pub who_servername: bool,
    /// `HIS_WHO_HOPCOUNT`: WHO shows hop count 0 for the client itself and 3 for everyone else.
    pub who_hopcount: bool,
    /// `HIS_MAP`: MAP answers only a notice that it is disabled.
    pub map: bool,
    /// `HIS_LINKS`: LINKS answers only `365` and a notice that it is disabled.
    pub links: bool,
    /// `HIS_SERVERNAME`: the server name shown instead of the real one (IRCu: `*.undernet.org`).
    pub servername: String,
    /// `HIS_SERVERINFO`: the server description shown instead of the real one (IRCu: `The Undernet Underworld`).
    pub serverinfo: String,
    /// `HIS_URLSERVERS`: the page the MAP/LINKS notice points to; `None` leaves the pointer out.
    pub urlservers: Option<String>,
    /// `HIS_WHOIS_IDLETIME`: WHOIS shows `317` (idle, signon) of a local user only to the user itself or for the
    /// two-parameter form (`WHOIS nick nick`).
    #[serde(default = "his_default")]
    pub whois_idletime: bool,
    /// `HIS_REMOTE`: the `<server>` forms of TIME, VERSION, MOTD, LUSERS and STATS are refused with `481` to anyone but
    /// an operator, and WHOIS `<x> <nick>` is aimed at `<nick>`'s server.
    #[serde(default = "his_default")]
    pub remote: bool,
    /// `HIS_NETSPLIT`: users lost in a split quit with `*.net *.split` instead of `<this server> <their server>`.
    #[serde(default = "his_default")]
    pub netsplit: bool,
    /// `HIS_MODEWHO`: a server's `MODE` (and, here, its `KICK`: a merge's Net Rider kicks, which IRCu always sends from
    /// the hidden name) comes from [`HisConfig::servername`].
    #[serde(default = "his_default")]
    pub modewho: bool,
    /// `HIS_SNOTICES`: server notices are removed from users (non-operators).
    #[serde(default = "his_default")]
    pub snotices: bool,
    /// `HIS_SNOTICES_OPER_ONLY`: only an operator may set `+s`.
    #[serde(default = "his_default")]
    pub snotices_oper_only: bool,
    /// `HIS_DEBUG_OPER_ONLY`: only an operator may set `+g`.
    #[serde(default = "his_default")]
    pub debug_oper_only: bool,
    /// `HIS_WALLOPS`: WALLOPS reach operators only.
    #[serde(default = "his_default")]
    pub wallops: bool,
    /// `HIS_TRACE`: TRACE is removed from users.
    #[serde(default = "his_default")]
    pub trace: bool,
    /// `HIS_STATS_<letter>` and `HIS_STATS_IAUTH`: which STATS queries are operator-only.
    #[serde(default)]
    pub stats: HisStats,
    /// `HIS_WEBIRC`: WHOIS shows WebIRC status only about oneself, and no `^` username prefix.
    #[serde(default = "his_default")]
    pub webirc: bool,
    /// `HIS_BANWHO`: which server set a ban or a topic is not shown: a server's `TOPIC` comes from
    /// [`HisConfig::servername`] (`m_topic.c` `do_settopic`).
    #[serde(default = "his_default")]
    pub banwho: bool,
    /// `HIS_KILLWHO`: which server or operator performed a kill is not shown.
    #[serde(default = "his_default")]
    pub killwho: bool,
    /// `HIS_REWRITE`: remote numerics come from this server.
    #[serde(default = "his_default")]
    pub rewrite: bool,
}

/// IRCu's `HIS_STATS_*` features (`ircd_features.c`): the STATS letters hidden from non-operators, and
/// `HIS_STATS_IAUTH`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HisStats {
    /// The hidden letters, in [`HisStats::LETTERS`] order.
    pub hidden: String,
    /// `HIS_STATS_IAUTH`: `STATS IAUTH`/`IAUTHCONF` are removed from users.
    pub iauth: bool,
}

impl HisStats {
    /// Every letter with a `HIS_STATS_<letter>` feature, in `ircd_features.c` order.
    pub const LETTERS: &'static str = "acCdefgijJklLmMopqrRsStTuUvwWxyz";

    /// IRCu's defaults: every letter hidden but `u` and `w`; `iauth` hidden.
    pub fn ircu() -> HisStats {
        HisStats {
            hidden: HisStats::LETTERS
                .chars()
                .filter(|c| !matches!(c, 'u' | 'w'))
                .collect(),
            iauth: true,
        }
    }

    /// Nothing hidden.
    pub fn off() -> HisStats {
        HisStats {
            hidden: String::new(),
            iauth: false,
        }
    }

    /// `HIS_STATS_<letter>` is on.
    pub fn hides(&self, letter: char) -> bool {
        self.hidden.contains(letter)
    }

    /// Set `HIS_STATS_<letter>`; `false` for a letter not in [`HisStats::LETTERS`].
    pub fn set(&mut self, letter: char, hide: bool) -> bool {
        if !HisStats::LETTERS.contains(letter) {
            return false;
        }
        self.hidden = HisStats::LETTERS
            .chars()
            .filter(|&c| if c == letter { hide } else { self.hides(c) })
            .collect();
        true
    }
}

impl Default for HisStats {
    fn default() -> HisStats {
        HisStats::ircu()
    }
}

/// A head-in-sand flag missing from serialized state: IRCu's default (on).
fn his_default() -> bool {
    true
}

impl HisConfig {
    /// IRCu's defaults for the network `network`: every feature on, `*.<network>` and `The <network> Underworld`.
    pub fn ircu(network: &str) -> HisConfig {
        HisConfig {
            whois_servername: true,
            who_servername: true,
            who_hopcount: true,
            map: true,
            links: true,
            servername: format!("*.{network}"),
            serverinfo: format!("The {network} Underworld"),
            urlservers: None,
            whois_idletime: true,
            remote: true,
            netsplit: true,
            modewho: true,
            snotices: true,
            snotices_oper_only: true,
            debug_oper_only: true,
            wallops: true,
            trace: true,
            stats: HisStats::ircu(),
            webirc: true,
            banwho: true,
            killwho: true,
            rewrite: true,
        }
    }

    /// Nothing hidden (the names stay IRCu's defaults).
    pub fn off(network: &str) -> HisConfig {
        HisConfig {
            whois_servername: false,
            who_servername: false,
            who_hopcount: false,
            map: false,
            links: false,
            whois_idletime: false,
            remote: false,
            netsplit: false,
            modewho: false,
            snotices: false,
            snotices_oper_only: false,
            debug_oper_only: false,
            wallops: false,
            trace: false,
            stats: HisStats::off(),
            webirc: false,
            banwho: false,
            killwho: false,
            rewrite: false,
            ..HisConfig::ircu(network)
        }
    }
}

impl ServerConfig {
    /// A config with every tunable at its default.
    pub fn new(server_name: &str, network_name: &str) -> ServerConfig {
        ServerConfig {
            server_name: server_name.to_string(),
            network_name: network_name.to_string(),
            version: DEFAULT_VERSION.to_string(),
            created: DEFAULT_CREATED.to_string(),
            motd: None,
            sasl_plain: true,
            sasl_external: false,
            sasl_service: None,
            sasl_p10: false,
            account_lookup: false,
            sweep_interval_ms: DEFAULT_SWEEP_INTERVAL_MS,
            settle_defer_ms: DEFAULT_SETTLE_DEFER_MS,
            ghost_close_ms: DEFAULT_GHOST_CLOSE_MS,
            msg_rate_limit: false,
            msg_burst: DEFAULT_MSG_BURST,
            msg_refill_ms: DEFAULT_MSG_REFILL_MS,
            max_queued_deliveries: DEFAULT_MAX_QUEUED_DELIVERIES,
            his: HisConfig::ircu(network_name),
            flood: FloodConfig::DEFAULT,
            ipcheck: IpCheckConfig::default(),
            lookup: LookupConfig::OFF,
            admin: AdminInfo::default(),
            default_list_param: None,
            opers: Vec::new(),
            connexit_notices: false,
            reload_notices: true,
            config_opercmds: false,
            hydra_ip_check: true,
            hydra_attach_burst: DEFAULT_HYDRA_ATTACH_BURST,
            hydra_attach_refill_ms: DEFAULT_HYDRA_ATTACH_REFILL_MS,
            resume: ResumeConfig::default(),
            clients: Vec::new(),
            caps: CapToggles::ALL_ON,
            sts: None,
            classes: Vec::new(),
            disabled_checks: Vec::new(),
            forced_nick: false,
            network_file: None,
        }
    }
}

/// Tests that send many lines at one instant: `cfg` without IRCu's input lag (the receive-queue limits stay).
#[cfg(test)]
pub(crate) fn unthrottled(mut cfg: ServerConfig) -> ServerConfig {
    cfg.flood.client_throttle = false;
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let c = ServerConfig::new("hub1.testnet", "testnet");
        assert_eq!(c.server_name, "hub1.testnet");
        assert_eq!(c.network_name, "testnet");
        assert_eq!(c.version, ircu3_version::VERSION);
        assert_eq!(c.motd, None);
        assert!(!c.sasl_external);
        assert_eq!(c.sweep_interval_ms, 1_000);
        assert_eq!(c.settle_defer_ms, 5_000);
        assert_eq!(c.ghost_close_ms, 10_000);
        assert_eq!(c.his, HisConfig::ircu("testnet"));
        assert!(!c.msg_rate_limit, "an extra: off by default");
        assert_eq!(c.flood.client_flood, 1024);
        assert_eq!(c.flood.client_tag_flood, 8192);
        assert!(c.flood.client_throttle);
        assert_eq!(c.lookup, LookupConfig::OFF, "a host must answer lookups");
        assert_eq!(c.admin, AdminInfo::default());
        assert_eq!(c.default_list_param, None);
        assert!(c.opers.is_empty());
        assert!(!c.connexit_notices, "IRCu's CONNEXIT_NOTICES is off");
        assert!(c.hydra_ip_check);
        assert_eq!(
            (c.hydra_attach_burst, c.hydra_attach_refill_ms),
            (5, 12_000)
        );
        assert_eq!(c.resume, ResumeConfig::default());
        assert!(!c.resume.enabled, "resume is opt-in");
        assert!(c.resume.tls_only && !c.resume.sasl_first);
        assert_eq!((c.resume.hold_secs, c.resume.brb_secs), (60, 60));
        assert!(c.resume.hold_on_disconnect && c.resume.hold_on_ping_timeout);
        assert_eq!(c.resume.max_attempts, 3);
        // Serialized configs of older builds read the Hydra settings as their defaults.
        let mut v = serde_json::to_value(&c).expect("json");
        let o = v.as_object_mut().expect("object");
        assert!(c.clients.is_empty());
        assert_eq!(c.caps, CapToggles::ALL_ON, "IRCu's FEAT_CAP_* are on");
        for k in [
            "hydra_ip_check",
            "hydra_attach_burst",
            "hydra_attach_refill_ms",
            "resume",
            "clients",
            "caps",
            "classes",
        ] {
            o.remove(k);
        }
        // So do the flood settings (a handover from an older build): the throttle, on.
        let flood = o
            .get_mut("flood")
            .and_then(|f| f.as_object_mut())
            .expect("flood");
        for k in [
            "oper_lag_exempt",
            "overflow",
            "throttle_max_secs",
            "max_throttled_per_ip",
            "max_throttled_percent",
            "max_clients",
            "sendq_handoff_window_secs",
        ] {
            assert!(flood.remove(k).is_some(), "{k}");
        }
        assert_eq!(serde_json::from_value::<ServerConfig>(v).expect("parse"), c);
    }

    /// Throttle instead of kill by default, opers charged lag, the caps.
    #[test]
    fn flood_defaults_throttle_and_ircu_kills() {
        let d = FloodConfig::default();
        assert_eq!(d, FloodConfig::DEFAULT);
        assert_eq!(d.overflow, FloodOverflow::Throttle);
        assert!(!d.oper_lag_exempt, "IRCu charges operators");
        assert_eq!(
            (
                d.throttle_max_secs,
                d.max_throttled_per_ip,
                d.max_throttled_percent
            ),
            (300, 2, 5)
        );
        assert_eq!(d.sendq_handoff_window_secs, 600);
        assert_eq!(d.max_throttled(), 204, "5 % of 4096");
        let tiny = FloodConfig {
            max_clients: 3,
            ..d
        };
        assert_eq!(tiny.max_throttled(), 1, "at least one");
        assert_eq!(FloodConfig::IRCU.overflow, FloodOverflow::Kill);
        assert_eq!(
            FloodConfig {
                overflow: FloodOverflow::Throttle,
                ..FloodConfig::IRCU
            },
            d
        );
        assert_eq!(
            serde_json::to_value(FloodOverflow::Kill).expect("json"),
            "kill"
        );
    }

    /// The built-in default class is ircu3's earlier constants; a `[[class]]` named `default` replaces it, and an
    /// unknown name falls back to the default.
    #[test]
    fn classes_resolve_by_name_with_the_default_as_fallback() {
        let mut c = ServerConfig::new("a", "b");
        let d = c.class(None);
        assert_eq!(
            d,
            ConnClass {
                name: "default".into(),
                sendq: 512 << 10,
                maxflood: 1024,
                pingfreq_secs: 90,
                maxlinks: 0,
            }
        );
        assert_eq!(c.class(Some("nope")), d);
        assert_eq!(c.class_limits(None), ClassLimits::default_for(&c.flood));
        assert_eq!(c.class_sendq(None), 512 << 10);
        let bots = ConnClass {
            name: "bots".into(),
            sendq: 4 << 20,
            maxflood: 8192,
            pingfreq_secs: 300,
            maxlinks: 10,
        };
        c.classes = vec![bots.clone()];
        assert_eq!(c.class(Some("bots")), bots);
        assert_eq!(
            c.class_limits(Some("bots")),
            ClassLimits {
                maxflood: 8192,
                pingfreq_secs: 300
            }
        );
        assert_eq!(c.class_sendq(Some("bots")), 4 << 20);
        assert_eq!(c.class(None), d);
        let default = ConnClass {
            name: "default".into(),
            sendq: 1 << 20,
            ..bots.clone()
        };
        c.classes.push(default.clone());
        assert_eq!(c.class(None), default);
        assert_eq!(c.class(Some("gone")), default, "a removed class");
        assert_eq!(c.class_sendq(None), 1 << 20);
    }

    #[test]
    fn serialized_his_without_new_flags_defaults_them_on() {
        let mut v = serde_json::to_value(HisConfig::off("t")).expect("json");
        let o = v.as_object_mut().expect("object");
        o.remove("whois_idletime");
        o.remove("remote");
        let h: HisConfig = serde_json::from_value(v).expect("parse");
        assert!(h.whois_idletime && h.remote);
    }

    /// The HIS flags and STATS letters read as IRCu's defaults from state serialized before them (a
    /// handover from an older build), and `[caps]` as all on.
    #[test]
    fn serialized_state_without_phase_8_settings_reads_ircu_defaults() {
        let mut v = serde_json::to_value(HisConfig::ircu("t")).expect("json");
        let o = v.as_object_mut().expect("object");
        for k in [
            "snotices",
            "snotices_oper_only",
            "debug_oper_only",
            "wallops",
            "trace",
            "stats",
            "webirc",
            "banwho",
            "killwho",
            "rewrite",
        ] {
            assert!(o.remove(k).is_some(), "{k}");
        }
        let h: HisConfig = serde_json::from_value(v).expect("parse");
        assert_eq!(h, HisConfig::ircu("t"));
        let caps: CapToggles = serde_json::from_str("{\"sasl\":false}").expect("parse");
        assert_eq!(
            caps,
            CapToggles {
                sasl: false,
                ..CapToggles::ALL_ON
            }
        );
    }

    /// `ircd_features.c`: every `HIS_STATS_<letter>` on but `u` and `w`; `HIS_STATS_IAUTH` on.
    #[test]
    fn his_stats_defaults_and_set() {
        let mut s = HisStats::ircu();
        assert_eq!(s.hidden, "acCdefgijJklLmMopqrRsStTUvWxyz");
        assert!(s.iauth && s.hides('k') && !s.hides('u') && !s.hides('w'));
        assert!(s.set('u', true) && s.hides('u'));
        assert!(s.set('k', false) && !s.hides('k'));
        assert_eq!(s.hidden, "acCdefgijJlLmMopqrRsStTuUvWxyz");
        assert!(!s.set('b', true), "no HIS_STATS_b");
        assert!(!s.hides('b'));
        assert_eq!(HisStats::off().hidden, "");
    }

    #[test]
    fn his_defaults_hide_as_ircu() {
        let h = HisConfig::ircu("testnet");
        assert!(h.whois_servername && h.who_servername && h.who_hopcount && h.map && h.links);
        assert!(h.whois_idletime && h.remote);
        assert_eq!(h.servername, "*.testnet");
        assert_eq!(h.serverinfo, "The testnet Underworld");
        assert_eq!(h.urlservers, None);
        let off = HisConfig::off("testnet");
        assert!(
            !(off.whois_servername
                || off.who_servername
                || off.who_hopcount
                || off.map
                || off.links
                || off.whois_idletime
                || off.remote)
        );
        assert_eq!(off.servername, "*.testnet");
    }

    #[test]
    fn serde_roundtrip() {
        let c = ServerConfig::new("a", "b");
        let json = serde_json::to_string(&c).expect("json");
        assert_eq!(
            serde_json::from_str::<ServerConfig>(&json).expect("parse"),
            c
        );
    }
}
