//! End-to-end IRC scenarios (design): real clients on the client listeners of a
//! running network, through the `Network` IRC methods.
//!
//! They run on both backends: the simulator's clients are simulated connections registered the
//! same way (`SimBackend` module docs). What the sim cannot model is skipped there, with a note:
//! TLS protocol versions and a node without a plaintext listener (`irc_sasl_and_tls`).
//!
//! Every scenario starts the topology, waits until it is ready, connects its
//! clients and checks the lines they receive, then that every client's model equals the
//! projection of its server's state ([`wait_views_converged`]).

use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_harness::irc::line::IrcLine;
use ircu3_harness::topology::TEST_ACCOUNTS;
use ircu3_harness::views::wait_views_converged;
use ircu3_harness::{IrcConnectOpts, TlsVersion};
use ircu3_scenarios::{Ctx, IrcLines, prefix_nick, scenario};

/// Budget of one expected line.
const LINE: Duration = Duration::from_secs(10);
/// Budget of client view convergence.
const VIEWS: Duration = Duration::from_secs(30);

/// Password of test account `name`.
fn password(name: &str) -> &'static str {
    TEST_ACCOUNTS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, p)| *p)
        .expect("test account")
}

/// Starts the topology and waits until channel operations are possible.
async fn start(ctx: &mut Ctx) -> anyhow::Result<()> {
    ctx.start().await?;
    ctx.wait_ready().await
}

/// `command` from user `nick` with first parameter `target` (channel or nick, case-insensitive).
fn user_cmd(
    command: &'static str,
    nick: &'static str,
    target: &'static str,
) -> impl Fn(&IrcLine) -> bool + Send + Sync + 'static {
    move |l| {
        l.command == command
            && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(nick))
            && l.params
                .first()
                .is_some_and(|t| t.eq_ignore_ascii_case(target))
    }
}

fn quit_from(nick: &str) -> impl Fn(&IrcLine) -> bool + Send + Sync + 'static {
    let nick = nick.to_string();
    move |l| l.command == "QUIT" && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(&nick))
}

fn numeric(code: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| l.command == code
}

/// Whether a failed connect failed because nothing accepts the connection: refused, reset, or
/// closed (EOF) before the server said anything.
fn refused_or_eof(err: &anyhow::Error) -> bool {
    let text = format!("{err:#}").to_ascii_lowercase();
    [
        "connection refused",
        "connection reset",
        "connection closed",
    ]
    .iter()
    .any(|w| text.contains(w))
}

fn has_tag(l: &IrcLine, tag: &str) -> bool {
    l.tags
        .get(tag)
        .is_some_and(|v| v.as_deref().is_some_and(|v| !v.is_empty()))
}

scenario!(
    seeds = 1,
    /// alice on the first hub (SASL PLAIN, plaintext) and bob on the last leaf (TLS) chat
    /// across servers.
    async fn irc_chat_across_servers(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let nodes = ctx.net.nodes();
        let hub = "hub1".to_string();
        let leaf = nodes
            .iter()
            .rfind(|n| n.starts_with("leaf"))
            .context("a leaf")?
            .clone();
        let mut lines = IrcLines::new();
        let net = ctx.net.as_mut();

        let alice = net
            .irc_connect(
                &hub,
                IrcConnectOpts::new("alice").sasl("alice", password("alice")),
            )
            .await?;
        lines
            .expect(net, alice, "903 (SASL success)", LINE, numeric("903"))
            .await?;
        let bob = net
            .irc_connect(
                &leaf,
                IrcConnectOpts::new("bob").tls(TlsVersion::Any).caps(),
            )
            .await?;

        // alice creates #ircu3 (op); bob's JOIN reaches alice, and bob's NAMES shows @alice.
        net.irc_send(alice, "JOIN #ircu3").await?;
        lines
            .expect(
                net,
                alice,
                "own JOIN #ircu3",
                LINE,
                user_cmd("JOIN", "alice", "#ircu3"),
            )
            .await?;
        net.irc_send(bob, "JOIN #ircu3").await?;
        lines
            .expect(
                net,
                alice,
                "bob's JOIN",
                LINE,
                user_cmd("JOIN", "bob", "#ircu3"),
            )
            .await?;
        // bob creates #bob; alice's JOIN reaches bob.
        net.irc_send(bob, "JOIN #bob").await?;
        lines
            .expect(
                net,
                bob,
                "own JOIN #bob",
                LINE,
                user_cmd("JOIN", "bob", "#bob"),
            )
            .await?;
        net.irc_send(alice, "JOIN #bob").await?;
        lines
            .expect(
                net,
                bob,
                "alice's JOIN",
                LINE,
                user_cmd("JOIN", "alice", "#bob"),
            )
            .await?;

        // PRIVMSG both ways, with msgid and server-time tags.
        net.irc_send(alice, "PRIVMSG #ircu3 :hello bob").await?;
        let m = lines
            .expect(net, bob, "alice's channel PRIVMSG", LINE, |l| {
                user_cmd("PRIVMSG", "alice", "#ircu3")(l)
                    && l.params.get(1).is_some_and(|t| t == "hello bob")
            })
            .await?;
        ensure!(
            has_tag(&m, "msgid") && has_tag(&m, "time"),
            "tags missing: {m:?}"
        );
        net.irc_send(bob, "PRIVMSG alice :hello alice").await?;
        let m = lines
            .expect(net, alice, "bob's private PRIVMSG", LINE, |l| {
                user_cmd("PRIVMSG", "bob", "alice")(l)
                    && l.params.get(1).is_some_and(|t| t == "hello alice")
            })
            .await?;
        ensure!(
            has_tag(&m, "msgid") && has_tag(&m, "time"),
            "tags missing: {m:?}"
        );

        // NAMES: @alice bob.
        net.irc_send(bob, "NAMES #ircu3").await?;
        let names = lines
            .expect(net, bob, "353 for #ircu3", LINE, |l| {
                l.command == "353" && l.params.get(2).is_some_and(|c| c == "#ircu3")
            })
            .await?;
        let got: BTreeSet<&str> = names
            .params
            .last()
            .map_or("", String::as_str)
            .split_whitespace()
            .collect();
        ensure!(got == BTreeSet::from(["@alice", "bob"]), "NAMES: {names:?}");

        // WHOIS names the remote server.
        net.irc_send(bob, "WHOIS alice").await?;
        let w = lines
            .expect(net, bob, "312 for alice", LINE, numeric("312"))
            .await?;
        ensure!(
            w.params.get(1).is_some_and(|n| n == "alice")
                && w.params
                    .get(2)
                    .is_some_and(|s| s == &format!("{hub}.testnet")),
            "WHOIS server: {w:?}"
        );
        net.irc_send(alice, "WHOIS bob").await?;
        let w = lines
            .expect(net, alice, "312 for bob", LINE, numeric("312"))
            .await?;
        ensure!(
            w.params
                .get(2)
                .is_some_and(|s| s == &format!("{leaf}.testnet")),
            "WHOIS server: {w:?}"
        );

        let clients = vec![(hub.clone(), alice), (leaf.clone(), bob)];
        wait_views_converged(net, &clients, VIEWS).await?;

        // bob quits; alice sees it.
        net.irc_send(bob, "QUIT :bye").await?;
        let q = lines
            .expect(net, alice, "bob's QUIT", LINE, quit_from("bob"))
            .await?;
        ensure!(
            q.params.first().is_some_and(|r| r.contains("bye")),
            "QUIT reason: {q:?}"
        );
        net.irc_close(bob).await?;
        net.irc_close(alice).await
    }
);

/// Budget of the first message a restarted server gets from another server: well under the message gap timeout
/// (`DEFAULT_MSG_GAP_TIMEOUT_MS`, 2 s), which the first message of every origin waited for before mesh protocol 3.
const FIRST_MESSAGE: Duration = Duration::from_millis(1_000);

scenario!(
    seeds = 5,
    /// alice on the first leaf has talked in #warm for a while when the second leaf restarts. Once the network shows
    /// it again, bob on it joins #warm and gets alice's next message at once: its hubs told it where her server's
    /// message stream stands (mesh protocol 3), so it does not wait for messages that will never come.
    async fn irc_first_message_after_a_restart_is_not_held(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let leaves: Vec<String> = ctx
            .net
            .nodes()
            .into_iter()
            .filter(|n| n.starts_with("leaf"))
            .collect();
        let [talker, restarted, ..] = leaves.as_slice() else {
            anyhow::bail!("two leaves needed: {leaves:?}");
        };
        let (talker, restarted) = (talker.clone(), restarted.clone());
        let mut lines = IrcLines::new();
        let net = ctx.net.as_mut();

        let alice = net
            .irc_connect(&talker, IrcConnectOpts::new("alice"))
            .await?;
        let carol = net
            .irc_connect("hub2", IrcConnectOpts::new("carol"))
            .await?;
        net.irc_send(alice, "JOIN #warm").await?;
        lines
            .expect(
                net,
                alice,
                "own JOIN",
                LINE,
                user_cmd("JOIN", "alice", "#warm"),
            )
            .await?;
        net.irc_send(carol, "JOIN #warm").await?;
        lines
            .expect(
                net,
                alice,
                "carol's JOIN",
                LINE,
                user_cmd("JOIN", "carol", "#warm"),
            )
            .await?;
        for i in 1..=3 {
            net.irc_send(alice, &format!("PRIVMSG #warm :before {i}"))
                .await?;
            lines
                .expect(net, carol, "alice's PRIVMSG", LINE, |l| {
                    user_cmd("PRIVMSG", "alice", "#warm")(l)
                        && l.params.get(1).is_some_and(|t| *t == format!("before {i}"))
                })
                .await?;
        }

        ctx.net.kill(&restarted).await?;
        ctx.net
            .restart(&restarted, ircu3_harness::NodeOverrides::default())
            .await?;
        ctx.wait_ready().await?;
        let net = ctx.net.as_mut();
        let bob = net
            .irc_connect(&restarted, IrcConnectOpts::new("bob"))
            .await?;
        net.irc_send(bob, "JOIN #warm").await?;
        lines
            .expect(
                net,
                alice,
                "bob's JOIN",
                LINE,
                user_cmd("JOIN", "bob", "#warm"),
            )
            .await?;
        net.irc_send(alice, "PRIVMSG #warm :after the restart")
            .await?;
        lines
            .expect(net, bob, "alice's first PRIVMSG", FIRST_MESSAGE, |l| {
                user_cmd("PRIVMSG", "alice", "#warm")(l)
                    && l.params.get(1).is_some_and(|t| t == "after the restart")
            })
            .await?;
        for c in [bob, carol, alice] {
            net.irc_close(c).await?;
        }
        Ok(())
    }
);

scenario!(
    seeds = 1,
    /// SASL success and failure, TLS 1.2 and 1.3 client handshakes, and a node rendered like a
    /// production config (no plaintext listener) refusing plaintext clients.
    async fn irc_sasl_and_tls(ctx: &mut Ctx) -> anyhow::Result<()> {
        let no_plain = ctx
            .topology
            .members()
            .last()
            .context("a member")?
            .name
            .clone();
        ctx.topology.set_plaintext_clients(&no_plain, false)?;
        start(ctx).await?;
        let sim = ctx.is_sim();
        let mut lines = IrcLines::new();
        let net = ctx.net.as_mut();

        // SASL PLAIN: 903 (and 900 in the welcome burst) for a good password, 904 for a bad one;
        // the failed client still registers, without an account.
        let good = net
            .irc_connect(
                "hub1",
                IrcConnectOpts::new("alice").sasl("alice", password("alice")),
            )
            .await?;
        lines.expect(net, good, "903", LINE, numeric("903")).await?;
        let logged_in = lines.expect(net, good, "900", LINE, numeric("900")).await?;
        ensure!(
            logged_in.params.get(2).is_some_and(|a| a == "alice"),
            "900: {logged_in:?}"
        );
        let bad = net
            .irc_connect(
                "hub1",
                IrcConnectOpts::new("mallory").sasl("bob", "wrong password"),
            )
            .await?;
        lines.expect(net, bad, "904", LINE, numeric("904")).await?;
        let bad_lines = lines.all(net, bad).await?;
        ensure!(
            !bad_lines.iter().any(|l| l.split(' ').nth(1) == Some("903")),
            "bad password logged in: {bad_lines:?}"
        );
        lines.expect(net, bad, "001", LINE, numeric("001")).await?;

        // The sim has no TLS and no per-node listeners: the TLS versions and the plaintext refusal
        // are Docker-only.
        if sim {
            eprintln!(
                "irc_sasl_and_tls on {}: TLS versions and plaintext refusal skipped (no TLS or \
                 listeners in the sim)",
                net.label()
            );
            net.irc_close(good).await?;
            return net.irc_close(bad).await;
        }

        // TLS 1.2-only and 1.3-only clients both register on the TLS port (6697).
        for (nick, version) in [("tls12", TlsVersion::Tls12), ("tls13", TlsVersion::Tls13)] {
            let c = net
                .irc_connect("hub2", IrcConnectOpts::new(nick).tls(version))
                .await
                .with_context(|| format!("{version:?} client"))?;
            lines.expect(net, c, "001", LINE, numeric("001")).await?;
            net.irc_close(c).await?;
        }

        // Plaintext is off unless configured: the node rendered without `client_listen_plain`
        // accepts TLS clients only; a plaintext connection is refused or closed unanswered.
        let tls = net
            .irc_connect(
                &no_plain,
                IrcConnectOpts::new("tlsonly").tls(TlsVersion::Any),
            )
            .await?;
        net.irc_close(tls).await?;
        let plain = net
            .irc_connect(
                &no_plain,
                IrcConnectOpts::new("plain").timeout(Duration::from_secs(5)),
            )
            .await;
        match plain {
            Ok(_) => anyhow::bail!(
                "{no_plain} without client_listen_plain registered a plaintext client"
            ),
            Err(e) => ensure!(
                refused_or_eof(&e),
                "{no_plain}: plaintext connect failed, but not by refusal or EOF: {e:#}"
            ),
        }

        // Mesh links refusing TLS 1.2 is checked where the mesh port is reachable:
        // `ircd::tls::tests::tls12_rejected` (the mesh port is not published to the host).
        net.irc_close(good).await?;
        net.irc_close(bad).await
    }
);
