//! The real cservice-api as the network's SASL policy service (opt-in): ircd's `[policy]` client against Undernet's
//! cservice-api (`internal/irc`), its Postgres and Redis, instead of the fake policyd. The harness runs them per
//! cluster when `IRCU3_POLICY=cservice-api` and seeds policyd's accounts plus `opal` (CService admin: an operator
//! grant) and `frank` (a registered client certificate, CERTONLY); see `ircu3_harness::csapi`.
//!
//! cservice-api takes its member pins from the network's signed config chain (`IRCU3_CSAPI_PINS=chain`, the
//! default): the members serve `GET /network-chain` to a chain token, cservice-api fetches it from every member and
//! verifies it against the network admin key, and every test starts by signing config version 1 of all members and
//! waiting until cservice-api follows it. `IRCU3_CSAPI_PINS=static` runs the suite with every member in
//! `irc.member_pins` instead (the chain test then skips).
//!
//! Every test prints a SKIP line and returns unless `IRCU3_DOCKER=1`, `IRCU3_POLICY=cservice-api` and the images
//! are there (cservice-api: `IRCU3_CSAPI_IMAGE`, default `ircu3-csapi:test`, `just csapi-build`; Postgres, Redis). Run:
//! `just csapi-test` (or `IRCU3_DOCKER=1 IRCU3_POLICY=cservice-api cargo nextest run -p ircu3-scenarios --test
//! cservice_api --test-threads 1`).

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, bail, ensure};
use ircu3_harness::csapi::{
    self, CERT_ACCOUNT, CHAIN_TOKEN, CertLogin, OPER_ACCOUNT, PinMode, PolicyBackend,
    cert_account_cert, sasl_with_cert,
};
use ircu3_harness::docker::{container_name, host_ip_from};
use ircu3_harness::irc::line::IrcLine;
use ircu3_harness::netconfig::propose_members;
use ircu3_harness::policyd::{TEST_TOTP_SECRET, totp};
use ircu3_harness::{
    ClientId, DockerBackend, InjectResult, IrcConnectOpts, Network, NodeOverrides,
};
use ircu3_scenarios::{Ctx, IrcLines, run_one, seed_from_run_id, topology};

/// Budget of one expected line.
const LINE: Duration = Duration::from_secs(10);
/// Budget of a SASL verdict while the policy service is down (ircd's per-attempt timeout is 5 s).
const DOWN: Duration = Duration::from_secs(20);
/// How long a restarted cservice-api or Redis may take to answer again.
const RECOVER: Duration = Duration::from_secs(90);
/// How long cservice-api may take to follow a newly applied signed config (it fetches every 10 s).
const CHAIN_FOLLOW: Duration = Duration::from_secs(60);
/// How long a proposed config may be refused as "no majority" / "not ready" while the mesh settles.
const PROPOSE: Duration = Duration::from_secs(30);
/// cservice-api's log message when it takes the pins of a verified head.
const PINS_LOGGED: &str = "\"msg\":\"irc: member pins from the signed network config\"";

/// Why the suite cannot run here, if it cannot.
async fn unavailable() -> Option<String> {
    if std::env::var("IRCU3_DOCKER").ok().as_deref() != Some("1") {
        return Some("IRCU3_DOCKER is not 1".into());
    }
    match csapi::policy_backend() {
        Ok(PolicyBackend::CserviceApi) => {}
        Ok(PolicyBackend::Policyd) => {
            return Some(format!("{} is not cservice-api", csapi::POLICY_ENV));
        }
        Err(e) => return Some(format!("{e:#}")),
    }
    for (image, how) in [
        (csapi::image(), "just csapi-build"),
        (csapi::POSTGRES_IMAGE.to_string(), "docker pull"),
        (csapi::REDIS_IMAGE.to_string(), "docker pull"),
    ] {
        match csapi::image_present(&image).await {
            Ok(true) => {}
            Ok(false) => return Some(format!("image {image} missing ({how})")),
            Err(e) => return Some(format!("{e:#}")),
        }
    }
    None
}

/// Runs `f` on a fresh Docker backend with cservice-api as the policy service, or prints a SKIP line.
fn run_csapi<F>(name: &str, f: F)
where
    F: AsyncFn(&mut Ctx) -> anyhow::Result<()> + Sync,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    if let Some(why) = rt.block_on(unavailable()) {
        eprintln!("SKIP {name}: {why}");
        return;
    }
    let mut topology = topology();
    match csapi::pin_mode().unwrap_or_else(|e| panic!("{name}: {e:#}")) {
        // The members serve their signed config chain to cservice-api.
        PinMode::Chain => topology.set_network_chain_token(Some(CHAIN_TOKEN.to_string())),
        PinMode::Static => {}
    }
    let backend = DockerBackend::new().unwrap_or_else(|e| panic!("{name}: docker backend: {e:#}"));
    let seed = seed_from_run_id(backend.run_id());
    let run = backend.run_id().to_string();
    if let Err(text) = rt.block_on(run_one(Box::new(backend), topology, seed, &f)) {
        panic!("SCENARIO FAILURE scenario={name} backend=docker run_id={run}\n{text}");
    }
}

/// Starts the network; with chain pins, signs config version 1 of every member and waits until cservice-api pins
/// them (before that it accepts no member: every SASL attempt would fail closed).
async fn start(ctx: &mut Ctx) -> anyhow::Result<()> {
    ctx.start().await?;
    ctx.wait_ready().await?;
    if !chain_pins(ctx) {
        return Ok(());
    }
    let members: Vec<String> = ctx
        .topology
        .initial_members()
        .into_iter()
        .map(|m| m.name)
        .collect();
    let first = first_member(ctx)?;
    propose_accepted(ctx, &first, &members, 1).await?;
    wait_logged(
        &run_id_of(ctx)?,
        &[&[PINS_LOGGED, "\"head_version\":1"]],
        CHAIN_FOLLOW,
    )
    .await
}

/// cservice-api follows the signed network config chain (the topology gives the members a chain token).
fn chain_pins(ctx: &Ctx) -> bool {
    ctx.topology.network_chain_token().is_some()
}

/// Proposes config `version` of `members` on `node` until the node takes it (a node still settling may briefly
/// answer "no majority" or "not ready").
async fn propose_accepted(
    ctx: &mut Ctx,
    node: &str,
    members: &[String],
    version: u64,
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + PROPOSE;
    loop {
        match propose_members(ctx.net.as_mut(), node, members, version).await? {
            InjectResult::Confirmed { .. } | InjectResult::Unconfirmed { .. } => return Ok(()),
            InjectResult::Refused { reason }
                if tokio::time::Instant::now() < deadline
                    && (reason == "no majority" || reason == "not ready") =>
            {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            InjectResult::Refused { reason } => {
                bail!("{node}: config v{version} refused: {reason}")
            }
        }
    }
}

fn run_id_of(ctx: &Ctx) -> anyhow::Result<String> {
    ctx.net
        .label()
        .split_once("run=")
        .map(|(_, id)| id.trim().to_string())
        .context("backend label has no run id")
}

fn first_member(ctx: &Ctx) -> anyhow::Result<String> {
    Ok(ctx
        .topology
        .members()
        .first()
        .context("a member")?
        .name
        .clone())
}

async fn docker(args: &[&str]) -> anyhow::Result<String> {
    let out = tokio::process::Command::new("docker")
        .args(args)
        .output()
        .await
        .with_context(|| format!("running docker {args:?}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    ensure!(out.status.success(), "docker {args:?} failed: {text}");
    Ok(text)
}

/// `host:port` of `node`'s TLS client listener.
async fn tls_addr(run_id: &str, node: &str) -> anyhow::Result<String> {
    let text = docker(&["port", &container_name(run_id, node), "6697/tcp"]).await?;
    let first = text.lines().next().context("no published port")?;
    let port = first.rsplit(':').next().context("malformed port line")?;
    let host = host_ip_from(std::env::var("IRCU3_HOST_IP").ok().as_deref());
    Ok(format!("{host}:{port}"))
}

fn numeric(code: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| l.command == code
}

/// The current TOTP code of `dave`, and one that is not valid now or one step either side.
// The code is for now on the wall clock, which cservice-api's container shares.
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
fn dave_codes() -> (String, String) {
    let step = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
        / 30;
    let code = |s: u64| totp(TEST_TOTP_SECRET, s).expect("totp");
    let valid: Vec<u32> = (step.saturating_sub(1)..=step + 1).map(code).collect();
    let wrong = (0..1_000_000u32)
        .find(|c| !valid.contains(c))
        .expect("a wrong code");
    (format!("{:06}", code(step)), format!("{wrong:06}"))
}

/// A PLAIN login of `account` with `password` as `nick` on `node`: whether it succeeded (`903`, `900` naming the
/// account) or failed (`904`, then still registered without an account). Returns the client.
async fn plain(
    net: &mut dyn Network,
    lines: &mut IrcLines,
    node: &str,
    (nick, account, password): (&str, &str, &str),
    ok: bool,
    budget: Duration,
) -> anyhow::Result<ClientId> {
    let id = net
        .irc_connect(node, IrcConnectOpts::new(nick).sasl(account, password))
        .await
        .with_context(|| format!("{nick}: connect"))?;
    if ok {
        lines
            .expect(net, id, &format!("{nick}: 903"), budget, numeric("903"))
            .await?;
        let logged_in = lines
            .expect(net, id, &format!("{nick}: 900"), LINE, numeric("900"))
            .await?;
        ensure!(
            logged_in.params.get(2).is_some_and(|a| a == account),
            "{nick}: 900 names another account: {logged_in:?}"
        );
    } else {
        lines
            .expect(net, id, &format!("{nick}: 904"), budget, numeric("904"))
            .await?;
        lines
            .expect(net, id, &format!("{nick}: 001"), LINE, numeric("001"))
            .await?;
        let all = lines.all(net, id).await?;
        ensure!(
            !all.iter()
                .any(|l| matches!(l.split(' ').nth(1), Some("900" | "903"))),
            "{nick}: logged in as {account} anyway: {all:?}"
        );
    }
    Ok(id)
}

/// PLAIN against the real service: a good password logs in (account name and id from cservice-api), a bad one, an
/// unknown account, a suspended account and a CERTONLY account without its certificate are refused (`904`, the
/// client still registers); TOTP rides at the end of the password (GNUWorld): the right code logs in, none or a
/// wrong one is refused.
async fn plain_logins(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    // ircd itself refuses SASL at once from an address with 5 recent refusals (`ircu3_irc::authfail`; every test
    // client comes from the Docker host): the refusals are spread over two members.
    let members = ctx.topology.members();
    let (one, two) = match members.as_slice() {
        [a, b, ..] => (a.name.clone(), b.name.clone()),
        _ => anyhow::bail!("the topology needs two members"),
    };
    let mut lines = IrcLines::new();
    let net = ctx.net.as_mut();
    let (code, wrong) = dave_codes();
    let cases: [(&str, &str, &str, String, bool); 9] = [
        (&one, "alice", "alice", "alice-secret".into(), true),
        (&one, "bob", "bob", "bob-secret".into(), true),
        (&one, "mallory", "bob", "wrong password".into(), false),
        (&one, "nobody", "nobody", "nobody-secret".into(), false),
        (&one, "dave", "dave", format!("dave-secret {code}"), true),
        (&one, "dave2", "dave", "dave-secret".into(), false),
        (&one, "dave3", "dave", format!("dave-secret {wrong}"), false),
        (&two, "eve", "eve", "eve-secret".into(), false),
        (&two, "frank", CERT_ACCOUNT.0, CERT_ACCOUNT.1.into(), false),
    ];
    let mut ids = Vec::new();
    for (node, nick, account, password, ok) in &cases {
        ids.push(plain(net, &mut lines, node, (nick, account, password), *ok, LINE).await?);
    }
    for id in ids {
        net.irc_close(id).await?;
    }
    // The verdicts are cservice-api's: it identified the caller by its pinned mesh certificate (the member name) and
    // gave its own reasons (logged, never shown to the client).
    let (m1, m2) = (
        format!("\"member\":\"{one}\""),
        format!("\"member\":\"{two}\""),
    );
    let allow = "\"msg\":\"irc sasl: allow\"";
    let deny = "\"msg\":\"irc sasl: deny\"";
    expect_logged(
        &run_id_of(ctx)?,
        &[
            &[allow, &m1, "\"account\":\"alice\""],
            &[allow, &m1, "\"account\":\"dave\""],
            &[deny, &m1, "\"reason\":\"invalid password\""],
            &[deny, &m1, "\"reason\":\"unknown user\""],
            &[deny, &m1, "\"reason\":\"Missing TOTP token\""],
            &[deny, &m1, "\"reason\":\"invalid TOTP token\""],
            &[deny, &m2, "\"reason\":\"account suspended\""],
            &[
                deny,
                &m2,
                "\"reason\":\"account requires certificate authentication\"",
            ],
        ],
    )
    .await
}

/// Waits (a few seconds: the log driver may lag) until cservice-api's log has, for each of `wants`, a line containing
/// every one of its parts.
async fn expect_logged(run_id: &str, wants: &[&[&str]]) -> anyhow::Result<()> {
    wait_logged(run_id, wants, LINE).await
}

/// [`expect_logged`] within `budget`.
async fn wait_logged(run_id: &str, wants: &[&[&str]], budget: Duration) -> anyhow::Result<()> {
    let cname = container_name(run_id, csapi::HOST);
    let deadline = tokio::time::Instant::now() + budget;
    loop {
        let logs = docker(&["logs", &cname]).await?;
        let missing: Vec<&&[&str]> = wants
            .iter()
            .filter(|parts| !logs.lines().any(|l| parts.iter().all(|p| l.contains(p))))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "cservice-api's log has no line with {missing:?}:\n{logs}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

#[test]
fn csapi_sasl_plain_totp_suspension_and_cert_only() {
    run_csapi(
        "csapi_sasl_plain_totp_suspension_and_cert_only",
        plain_logins,
    );
}

/// EXTERNAL against the real service: the client certificate registered to `frank` logs in as `frank` (GNUWorld's
/// EXTERNAL response is the username); the same certificate naming another account, another certificate, and an
/// empty response (no username, as GNUWorld requires one) are refused. PLAIN over TLS with the registered
/// certificate satisfies `frank`'s CERTONLY.
async fn external_logins(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let run = run_id_of(ctx)?;
    let node = first_member(ctx)?;
    let addr = tls_addr(&run, &node).await?;
    let cert = cert_account_cert();
    let stranger = ircu3_harness::certs::generate_member_cert("stranger");
    let check = |what: &str, login: &CertLogin, outcome: &str, account: Option<&str>| {
        ensure!(
            login.outcome == outcome && login.account.as_deref() == account && login.registered,
            "{what}: want {outcome} as {account:?} and registered, got {login:?}"
        );
        Ok(())
    };
    let login = sasl_with_cert(&addr, cert, "frank", "EXTERNAL", "frank", LINE).await?;
    check("EXTERNAL frank", &login, "903", Some("frank"))?;
    let login = sasl_with_cert(&addr, cert, "frank2", "EXTERNAL", "alice", LINE).await?;
    check(
        "EXTERNAL alice with frank's certificate",
        &login,
        "904",
        None,
    )?;
    let login = sasl_with_cert(&addr, &stranger, "frank3", "EXTERNAL", "frank", LINE).await?;
    check(
        "EXTERNAL frank with another certificate",
        &login,
        "904",
        None,
    )?;
    let login = sasl_with_cert(&addr, cert, "frank4", "EXTERNAL", "", LINE).await?;
    check("EXTERNAL without a username", &login, "904", None)?;
    // What the harness client sends for PLAIN (`sasl_plain_payload`, before base64).
    let (account, password) = CERT_ACCOUNT;
    let plain = format!("{account}\0{account}\0{password}");
    let login = sasl_with_cert(&addr, cert, "frank5", "PLAIN", &plain, LINE).await?;
    check(
        "PLAIN frank with the certificate",
        &login,
        "903",
        Some("frank"),
    )?;
    // ircd passed the client certificate's fingerprint on; cservice-api matched it against users_fingerprints.
    let allow = "\"msg\":\"irc sasl: allow\"";
    let deny = "\"msg\":\"irc sasl: deny\"";
    expect_logged(
        &run,
        &[
            &[
                allow,
                "\"mechanism\":\"EXTERNAL\"",
                "\"tls_client\":true",
                "\"account\":\"frank\"",
            ],
            &[
                deny,
                "\"reason\":\"certificate fingerprint does not match the account\"",
            ],
            &[
                deny,
                "\"reason\":\"Username required for SASL EXTERNAL authentication\"",
            ],
            &[
                allow,
                "\"mechanism\":\"PLAIN\"",
                "\"tls_client\":true",
                "\"account\":\"frank\"",
            ],
        ],
    )
    .await
}

#[test]
fn csapi_sasl_external_by_certificate() {
    run_csapi("csapi_sasl_external_by_certificate", external_logins);
}

/// PLAIN always checks the password: with `frank`'s registered client certificate a wrong password is refused
/// (`904`; GNUWorld would have let the certificate stand in for it), the right one logs in.
async fn plain_with_cert_needs_password(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let run = run_id_of(ctx)?;
    let node = first_member(ctx)?;
    let addr = tls_addr(&run, &node).await?;
    let cert = cert_account_cert();
    let (account, password) = CERT_ACCOUNT;
    let wrong = format!("{account}\0{account}\0not-{password}");
    let login = sasl_with_cert(&addr, cert, "frank", "PLAIN", &wrong, LINE).await?;
    ensure!(
        login.outcome == "904" && login.account.is_none() && login.registered,
        "PLAIN frank with the certificate and a wrong password: want 904 and registered, got {login:?}"
    );
    let right = format!("{account}\0{account}\0{password}");
    let login = sasl_with_cert(&addr, cert, "frank2", "PLAIN", &right, LINE).await?;
    ensure!(
        login.outcome == "903" && login.account.as_deref() == Some(account) && login.registered,
        "PLAIN frank with the certificate and the password: want 903 as frank, got {login:?}"
    );
    expect_logged(
        &run,
        &[
            &[
                "\"msg\":\"irc sasl: deny\"",
                "\"mechanism\":\"PLAIN\"",
                "\"tls_client\":true",
                "\"reason\":\"invalid password\"",
            ],
            &[
                "\"msg\":\"irc sasl: allow\"",
                "\"mechanism\":\"PLAIN\"",
                "\"tls_client\":true",
                "\"account\":\"frank\"",
            ],
        ],
    )
    .await
}

#[test]
fn csapi_plain_with_a_registered_certificate_needs_the_password() {
    run_csapi(
        "csapi_plain_with_a_registered_certificate_needs_the_password",
        plain_with_cert_needs_password,
    );
}

/// cservice-api's pins follow the signed network config: a member of it is accepted (a login on the last leaf
/// works); once a config without that leaf is signed and applied, cservice-api takes the new head and refuses the
/// leaf's certificate at the TLS handshake (a login on the restarted, removed leaf gets `904`), while the remaining
/// members are still accepted.
async fn chain_pins_follow_the_signed_config(ctx: &mut Ctx) -> anyhow::Result<()> {
    if !chain_pins(ctx) {
        eprintln!(
            "SKIP csapi_chain_pins_follow_the_signed_config: static pins ({}=static)",
            csapi::PINS_ENV
        );
        return Ok(());
    }
    start(ctx).await?;
    let run = run_id_of(ctx)?;
    let hub = first_member(ctx)?;
    let members = ctx.topology.initial_members();
    let victim = members
        .iter()
        .rev()
        .find(|m| m.role == ircu3_harness::topology::Role::Leaf)
        .context("a leaf")?
        .name
        .clone();
    let rest: Vec<String> = members
        .iter()
        .map(|m| m.name.clone())
        .filter(|n| *n != victim)
        .collect();
    let mut lines = IrcLines::new();

    // In the signed config: accepted.
    let net = ctx.net.as_mut();
    let id = plain(
        net,
        &mut lines,
        &victim,
        ("alice", "alice", "alice-secret"),
        true,
        LINE,
    )
    .await
    .with_context(|| format!("{victim} in the signed config"))?;
    net.irc_close(id).await?;

    // Voted out: the leaf is stopped and config 2 without it is signed; cservice-api follows the new head.
    net.kill(&victim).await?;
    propose_accepted(ctx, &hub, &rest, 2).await?;
    wait_logged(&run, &[&[PINS_LOGGED, "\"head_version\":2"]], CHAIN_FOLLOW).await?;

    // The removed leaf runs again (isolated, from its old files): cservice-api refuses its certificate, so its
    // clients' logins fail closed; the members still log in.
    let net = ctx.net.as_mut();
    net.restart(&victim, NodeOverrides::default()).await?;
    let id = plain(
        net,
        &mut lines,
        &victim,
        ("bob2", "bob", "bob-secret"),
        false,
        DOWN,
    )
    .await
    .with_context(|| format!("{victim} removed from the signed config"))?;
    net.irc_close(id).await?;
    let id = plain(
        net,
        &mut lines,
        &hub,
        ("bob", "bob", "bob-secret"),
        true,
        LINE,
    )
    .await
    .with_context(|| format!("{hub} still in the signed config"))?;
    net.irc_close(id).await?;
    expect_logged(&run, &[&["client certificate is not pinned"]]).await
}

#[test]
fn csapi_chain_pins_follow_the_signed_config() {
    run_csapi(
        "csapi_chain_pins_follow_the_signed_config",
        chain_pins_follow_the_signed_config,
    );
}

/// cservice-api's operator grant (`irc.oper_grants` by CService admin level): `opal`'s PLAIN login makes the user an
/// operator (`381`) of the granted class.
async fn oper_grant(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let node = first_member(ctx)?;
    let mut lines = IrcLines::new();
    let net = ctx.net.as_mut();
    let id = plain(
        net,
        &mut lines,
        &node,
        ("opal", OPER_ACCOUNT.0, OPER_ACCOUNT.1),
        true,
        LINE,
    )
    .await?;
    lines
        .expect(net, id, "opal: 381", LINE, numeric("381"))
        .await?;
    // An ordinary account gets no grant.
    let alice = plain(
        net,
        &mut lines,
        &node,
        ("alice", "alice", "alice-secret"),
        true,
        LINE,
    )
    .await?;
    lines
        .expect(net, alice, "alice: 001", LINE, numeric("001"))
        .await?;
    let all = lines.all(net, alice).await?;
    ensure!(
        !all.iter().any(|l| l.split(' ').nth(1) == Some("381")),
        "alice became an operator: {all:?}"
    );
    net.irc_close(alice).await?;
    net.irc_close(id).await
}

#[test]
fn csapi_oper_grant() {
    run_csapi("csapi_oper_grant", oper_grant);
}

/// SASL fails closed: with cservice-api stopped a login is refused (`904`, the client registers without an
/// account) and works again once it is back; with its Redis stopped cservice-api itself refuses every login
/// (its throttle fails closed) until Redis is back.
async fn fail_closed(ctx: &mut Ctx) -> anyhow::Result<()> {
    start(ctx).await?;
    let run = run_id_of(ctx)?;
    let node = first_member(ctx)?;
    let mut lines = IrcLines::new();
    let net = ctx.net.as_mut();
    let id = plain(
        net,
        &mut lines,
        &node,
        ("alice", "alice", "alice-secret"),
        true,
        LINE,
    )
    .await?;
    net.irc_close(id).await?;

    for (service, nick) in [(csapi::HOST, "alice2"), (csapi::REDIS_HOST, "alice3")] {
        let cname = container_name(&run, service);
        docker(&["stop", "-t", "2", &cname]).await?;
        let id = plain(
            net,
            &mut lines,
            &node,
            (nick, "alice", "alice-secret"),
            false,
            DOWN,
        )
        .await
        .with_context(|| format!("with {service} stopped"))?;
        net.irc_close(id).await?;
        docker(&["start", &cname]).await?;
        recovered(net, &mut lines, &node, service).await?;
    }
    // Without Redis the refusal was cservice-api's own.
    expect_logged(
        &run,
        &[&[
            "\"msg\":\"irc sasl: deny\"",
            "\"reason\":\"throttle unavailable\"",
        ]],
    )
    .await
}

/// Waits until alice can log in again after `service` restarted.
async fn recovered(
    net: &mut dyn Network,
    lines: &mut IrcLines,
    node: &str,
    service: &str,
) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + RECOVER;
    let mut attempt = 0;
    loop {
        attempt += 1;
        let nick = format!("back{attempt}");
        let id = net
            .irc_connect(
                node,
                IrcConnectOpts::new(&nick).sasl("alice", "alice-secret"),
            )
            .await?;
        let verdict = lines
            .expect(net, id, &format!("{nick}: SASL verdict"), DOWN, |l| {
                l.command == "903" || l.command == "904"
            })
            .await?;
        net.irc_close(id).await?;
        if verdict.command == "903" {
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "alice still refused {RECOVER:?} after {service} restarted"
        );
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

#[test]
fn csapi_sasl_fails_closed() {
    run_csapi("csapi_sasl_fails_closed", fail_closed);
}
