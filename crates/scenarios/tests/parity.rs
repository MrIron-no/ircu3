//! IRCu parity end to end, on the simulator and Docker: real client sessions across servers, then over a split and
//! its heal.
//!
//! - `parity_session_v6`: alice (SASL, the IRCv3 capabilities) and carol on one side of the split, bob and the
//!   operator on the other. Registration (SASL `903`, no `~` with ident lookups off, `+x` hiding the host behind
//!   the account), channel life (`+e` refused as ircu3's ban exceptions are off by default, bans, `+l`, `+i` and
//!   INVITE, KICK, `+D` and the derived `+d`, the reveal before the message), messaging (PRIVMSG/NOTICE, WALLCHOPS,
//!   CPRIVMSG, SILENCE, `+R`, `+c`, the deaf `+d`), IRCv3 (labeled-response in a batch, echo-message, account-tag,
//!   multi-prefix, extended-join), operators (OPER, remote STATS and TRACE, remote TIME and WHOIS, JUPE, a nick jupe
//!   from a signed network config), then a split: alice's side creates `#ride` `+i` first, bob's side later, and at
//!   the heal bob is kicked as a Net Rider; split quits and the rejoin, and chat after the heal. The views converge.
//!   KILL across servers and a G-line set during a split are `opers.rs`'s and `bans.rs`'s scenarios.

use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_harness::irc::line::{IrcLine, parse};
use ircu3_harness::topology::{TEST_ACCOUNTS, TEST_OPER};
use ircu3_harness::views::wait_views_converged;
use ircu3_harness::{ClientId, IrcConnectOpts, Network};
use ircu3_scenarios::{Ctx, IrcLines, mode_changes, prefix_nick, scenario, split_groups};

/// Budget of one expected line.
const LINE: Duration = Duration::from_secs(20);
/// Budget of client view convergence.
const VIEWS: Duration = Duration::from_secs(30);
/// Gap between the two sides' creations of `#ride`, so alice's is the older on any clock.
const SPLIT_GAP_MS: u64 = 1_500;
/// The IRCv3 capabilities alice asks for besides the harness's (`message-tags`, `server-time`, `multi-prefix`).
const ALICE_CAPS: [&str; 10] = [
    "echo-message",
    "account-tag",
    "labeled-response",
    "batch",
    "extended-join",
    "away-notify",
    "account-notify",
    "invite-notify",
    "userhost-in-names",
    "chghost",
];

fn password(name: &str) -> &'static str {
    TEST_ACCOUNTS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, p)| *p)
        .expect("test account")
}

fn numeric(code: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| l.command == code
}

/// `command` from `nick` whose first parameter is `target` and last `text` (if given).
fn from(
    nick: &'static str,
    command: &'static str,
    target: &'static str,
    text: Option<&'static str>,
) -> impl Fn(&IrcLine) -> bool {
    move |l| {
        l.command == command
            && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(nick))
            && l.params
                .first()
                .is_some_and(|t| t.eq_ignore_ascii_case(target))
            && text.is_none_or(|t| l.params.last().is_some_and(|p| p == t))
    }
}

/// The client-facing name of `client`'s server: the prefix of its `001`.
async fn server_name(
    net: &mut dyn Network,
    lines: &mut IrcLines,
    client: ClientId,
) -> anyhow::Result<String> {
    lines
        .all(net, client)
        .await?
        .iter()
        .filter_map(|raw| parse(raw.as_bytes()).ok())
        .find(|l| l.command == "001")
        .and_then(|l| l.prefix)
        .context("no 001")
}

/// A `MODE` line with each of `want` (`(sign, letter)`) among its changes, in any order: the views render the
/// state's change, not the command's text.
fn modes(want: &'static [(char, char)]) -> impl Fn(&IrcLine) -> bool {
    move |l| {
        l.command == "MODE" && {
            let changes = mode_changes(l);
            want.iter()
                .all(|(s, m)| changes.iter().any(|(s2, m2, _)| s == s2 && m == m2))
        }
    }
}

/// Every line `client` received so far (to check absences against a later marker).
async fn mark(
    net: &mut dyn Network,
    lines: &mut IrcLines,
    client: ClientId,
) -> anyhow::Result<usize> {
    Ok(lines.all(net, client).await?.len())
}

/// No line `client` received since `since` (a [`mark`]) satisfies `pred`.
async fn none_since(
    net: &mut dyn Network,
    lines: &mut IrcLines,
    client: ClientId,
    since: usize,
    what: &str,
    pred: impl Fn(&IrcLine) -> bool,
) -> anyhow::Result<()> {
    let all = lines.all(net, client).await?;
    let hit = all[since.min(all.len())..]
        .iter()
        .find(|raw| parse(raw.as_bytes()).is_ok_and(|l| pred(&l)));
    ensure!(hit.is_none(), "{client:?} received {what}: {hit:?}");
    Ok(())
}

scenario!(
    seeds = 5,
    async fn parity_session_v6(ctx: &mut Ctx) -> anyhow::Result<()> {
        ctx.start().await?;
        ctx.wait_ready().await?;
        let [a, b] = split_groups(&ctx.topology);
        ensure!(a.len() >= 2 && b.len() >= 2, "each side needs two members");
        let (alice_on, carol_on) = (a[0].clone(), a[1].clone());
        let (bob_on, op_on) = (b[0].clone(), b[b.len() - 1].clone());
        let mut lines = IrcLines::new();
        let net = ctx.net.as_mut();

        // Registration: SASL, ident off (no `~`), `+x` behind the account.
        let alice = net
            .irc_connect(
                &alice_on,
                IrcConnectOpts::new("alice")
                    .sasl("alice", password("alice"))
                    .extra_caps(&ALICE_CAPS),
            )
            .await?;
        lines
            .expect(net, alice, "903", LINE, numeric("903"))
            .await?;
        let carol = net
            .irc_connect(
                &carol_on,
                IrcConnectOpts::new("carol")
                    .caps()
                    .extra_caps(&["account-tag"]),
            )
            .await?;
        let bob = net.irc_connect(&bob_on, IrcConnectOpts::new("bob")).await?;
        // With multi-prefix: joining after the `+ov`, op could not learn bob's voice from `353` otherwise (IRCu's too).
        let op = net
            .irc_connect(&op_on, IrcConnectOpts::new("op").caps())
            .await?;
        let isupport = lines
            .expect(net, bob, "005 with CHANMODES", LINE, |l| {
                l.command == "005" && l.params.iter().any(|p| p.starts_with("CHANMODES="))
            })
            .await?;
        ensure!(
            isupport
                .params
                .iter()
                .any(|p| p == "CHANMODES=b,k,l,imnpstrDdRcCuMZ"),
            "v6 005 without ban exceptions: {isupport:?}"
        );
        net.irc_send(alice, "MODE alice +x").await?;
        // With `chghost` the own host change is a `CHGHOST` (no `396`).
        let hidden = lines
            .expect(net, alice, "CHGHOST", LINE, |l| l.command == "CHGHOST")
            .await?;
        ensure!(
            hidden.params == ["alice", "alice.users.undernet.org"],
            "CHGHOST: {hidden:?}"
        );
        // Every server knows every user before the cross-server checks.
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        net.irc_send(carol, "WHOIS alice").await?;
        let whois = lines
            .expect(net, carol, "311", LINE, numeric("311"))
            .await?;
        ensure!(
            whois.params.get(2).map(String::as_str) == Some("alice")
                && whois.params.get(3).map(String::as_str) == Some("alice.users.undernet.org"),
            "311 (no ~, the hidden host): {whois:?}"
        );
        lines
            .expect(net, carol, "330", LINE, numeric("330"))
            .await?;

        // Channel life.
        net.irc_send(alice, "JOIN #par").await?;
        lines
            .expect(
                net,
                alice,
                "own JOIN",
                LINE,
                from("alice", "JOIN", "#par", None),
            )
            .await?;
        // alice founds `#par` before anyone else joins (a concurrent creation would show views catching up).
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        net.irc_send(alice, "MODE #par +e *!*@x").await?;
        lines
            .expect(net, alice, "472 for +e", LINE, |l| {
                l.command == "472" && l.params.get(1).map(String::as_str) == Some("e")
            })
            .await?;
        net.irc_send(bob, "JOIN #par").await?;
        lines
            .expect(
                net,
                alice,
                "bob's JOIN",
                LINE,
                from("bob", "JOIN", "#par", None),
            )
            .await?;
        net.irc_send(carol, "JOIN #par").await?;
        let join = lines
            .expect(
                net,
                alice,
                "carol's extended JOIN",
                LINE,
                from("carol", "JOIN", "#par", None),
            )
            .await?;
        ensure!(
            join.params.len() == 3 && join.params[1] == "*",
            "extended-join: {join:?}"
        );
        net.irc_send(alice, "MODE #par +ov bob bob").await?;
        lines
            .expect(net, carol, "the +ov", LINE, |l| {
                modes(&[('+', 'o'), ('+', 'v')])(l)
            })
            .await?;
        net.irc_send(alice, "NAMES #par").await?;
        let names = lines
            .expect(net, alice, "353", LINE, numeric("353"))
            .await?;
        let entries = names.params.last().cloned().unwrap_or_default();
        ensure!(
            entries.split(' ').any(|e| e.starts_with("@+bob!bob@")),
            "multi-prefix and userhost-in-names: {entries}"
        );
        net.irc_send(alice, "MODE #par +b carol!*@*").await?;
        net.irc_send(alice, "KICK #par carol :banned").await?;
        lines
            .expect(net, carol, "the KICK", LINE, |l| {
                l.command == "KICK" && l.params.get(1).is_some_and(|n| n == "carol")
            })
            .await?;
        net.irc_send(carol, "JOIN #par").await?;
        lines
            .expect(net, carol, "474", LINE, numeric("474"))
            .await?;
        net.irc_send(alice, "MODE #par -b+il carol!*@* 5").await?;
        lines
            .expect(net, bob, "-b+il", LINE, |l| {
                modes(&[('-', 'b'), ('+', 'i'), ('+', 'l')])(l)
            })
            .await?;
        net.irc_send(carol, "JOIN #par").await?;
        lines
            .expect(net, carol, "473", LINE, numeric("473"))
            .await?;
        net.irc_send(alice, "INVITE carol #par").await?;
        lines
            .expect(
                net,
                carol,
                "the INVITE",
                LINE,
                from("alice", "INVITE", "carol", Some("#par")),
            )
            .await?;
        net.irc_send(carol, "JOIN #par").await?;
        lines
            .expect(
                net,
                alice,
                "carol's JOIN",
                LINE,
                from("carol", "JOIN", "#par", None),
            )
            .await?;
        net.irc_send(alice, "MODE #par -i+l 3").await?;
        lines
            .expect(net, carol, "-i+l", LINE, |l| {
                modes(&[('-', 'i'), ('+', 'l')])(l)
            })
            .await?;
        // op (outside the channel) sees no MODE line: wait until its server has applied the change.
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        net.irc_send(op, "JOIN #par").await?;
        lines.expect(net, op, "471", LINE, numeric("471")).await?;

        // `+D`: op's join is hidden until op speaks; `-D` with op still delayed shows `+d`.
        net.irc_send(alice, "MODE #par -l+D").await?;
        lines
            .expect(net, bob, "-l+D", LINE, |l| {
                modes(&[('-', 'l'), ('+', 'D')])(l)
            })
            .await?;
        let before = mark(net, &mut lines, alice).await?;
        // op (outside the channel) sees no MODE line: wait until its server has applied the change.
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        net.irc_send(op, "JOIN #par").await?;
        lines
            .expect(
                net,
                op,
                "op's own JOIN",
                LINE,
                from("op", "JOIN", "#par", None),
            )
            .await?;
        // alice's server holds op's delayed join before `-D`.
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        net.irc_send(alice, "MODE #par -D").await?;
        lines
            .expect(net, alice, "-D+d", LINE, |l| {
                modes(&[('-', 'D'), ('+', 'd')])(l)
            })
            .await?;
        none_since(
            net,
            &mut lines,
            alice,
            before,
            "op's delayed JOIN",
            from("op", "JOIN", "#par", None),
        )
        .await?;
        net.irc_send(op, "PRIVMSG #par :revealed").await?;
        lines
            .expect(
                net,
                alice,
                "op's revealing JOIN",
                LINE,
                from("op", "JOIN", "#par", None),
            )
            .await?;
        lines
            .expect(
                net,
                alice,
                "op's message after it",
                LINE,
                from("op", "PRIVMSG", "#par", Some("revealed")),
            )
            .await?;

        // Messaging and IRCv3.
        net.irc_send(alice, "PRIVMSG #par :hello").await?;
        lines
            .expect(
                net,
                alice,
                "echo-message",
                LINE,
                from("alice", "PRIVMSG", "#par", Some("hello")),
            )
            .await?;
        let tagged = lines
            .expect(
                net,
                carol,
                "alice's message",
                LINE,
                from("alice", "PRIVMSG", "#par", Some("hello")),
            )
            .await?;
        ensure!(
            tagged.tags.get("account").and_then(|v| v.as_deref()) == Some("alice"),
            "account-tag: {tagged:?}"
        );
        lines
            .expect(
                net,
                bob,
                "alice's message",
                LINE,
                from("alice", "PRIVMSG", "#par", Some("hello")),
            )
            .await?;
        net.irc_send(alice, "@label=w1 WHOIS carol").await?;
        let labeled = lines
            .expect(net, alice, "the labeled batch", LINE, |l| {
                l.command == "BATCH"
                    && l.tags.get("label").and_then(|v| v.as_deref()) == Some("w1")
                    && l.params.get(1).is_some_and(|t| t == "labeled-response")
            })
            .await?;
        ensure!(
            labeled.params.first().is_some_and(|r| r.starts_with('+')),
            "{labeled:?}"
        );
        lines
            .expect(net, alice, "318 in the batch", LINE, |l| {
                l.command == "318" && l.tags.contains_key("batch")
            })
            .await?;
        let before = mark(net, &mut lines, carol).await?;
        net.irc_send(alice, "WALLCHOPS #par :ops only").await?;
        lines
            .expect(
                net,
                bob,
                "WALLCHOPS",
                LINE,
                from("alice", "NOTICE", "@#par", Some("@ ops only")),
            )
            .await?;
        net.irc_send(alice, "PRIVMSG carol :after wallchops")
            .await?;
        lines
            .expect(
                net,
                carol,
                "alice's marker",
                LINE,
                from("alice", "PRIVMSG", "carol", Some("after wallchops")),
            )
            .await?;
        none_since(
            net,
            &mut lines,
            carol,
            before,
            "WALLCHOPS without op",
            |l| l.command == "NOTICE" && l.params.first().is_some_and(|t| t == "@#par"),
        )
        .await?;
        net.irc_send(bob, "CPRIVMSG carol #par :whisper").await?;
        lines
            .expect(
                net,
                carol,
                "CPRIVMSG",
                LINE,
                from("bob", "PRIVMSG", "carol", Some("whisper")),
            )
            .await?;
        net.irc_send(carol, "SILENCE +bob!*@*").await?;
        lines
            .expect(net, carol, "the SILENCE echo", LINE, |l| {
                l.command == "SILENCE"
            })
            .await?;
        let before = mark(net, &mut lines, carol).await?;
        net.irc_send(bob, "PRIVMSG carol :silenced").await?;
        net.irc_send(bob, "PRIVMSG #par :after silence").await?;
        lines
            .expect(
                net,
                carol,
                "bob's channel message",
                LINE,
                from("bob", "PRIVMSG", "#par", Some("after silence")),
            )
            .await?;
        none_since(
            net,
            &mut lines,
            carol,
            before,
            "a silenced message",
            from("bob", "PRIVMSG", "carol", None),
        )
        .await?;
        net.irc_send(carol, "SILENCE -bob!*@*").await?;
        net.irc_send(carol, "MODE carol +R").await?;
        lines
            .expect(net, carol, "+R", LINE, |l| modes(&[('+', 'R')])(l))
            .await?;
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        net.irc_send(bob, "PRIVMSG carol :no account").await?;
        lines.expect(net, bob, "477", LINE, numeric("477")).await?;
        net.irc_send(alice, "PRIVMSG carol :with account").await?;
        lines
            .expect(
                net,
                carol,
                "alice's message",
                LINE,
                from("alice", "PRIVMSG", "carol", Some("with account")),
            )
            .await?;
        net.irc_send(carol, "MODE carol -R+d").await?;
        lines
            .expect(net, carol, "-R+d", LINE, |l| {
                modes(&[('-', 'R'), ('+', 'd')])(l)
            })
            .await?;
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        let before = mark(net, &mut lines, carol).await?;
        net.irc_send(alice, "PRIVMSG #par :deaf carol misses this")
            .await?;
        net.irc_send(alice, "PRIVMSG carol :after deaf").await?;
        lines
            .expect(
                net,
                carol,
                "alice's marker",
                LINE,
                from("alice", "PRIVMSG", "carol", Some("after deaf")),
            )
            .await?;
        none_since(
            net,
            &mut lines,
            carol,
            before,
            "a channel message while deaf",
            from("alice", "PRIVMSG", "#par", None),
        )
        .await?;
        net.irc_send(carol, "MODE carol -d").await?;
        net.irc_send(alice, "MODE #par +c").await?;
        lines
            .expect(net, bob, "+c", LINE, |l| modes(&[('+', 'c')])(l))
            .await?;
        net.irc_send(bob, "PRIVMSG #par :\u{3}04red").await?;
        lines
            .expect(net, bob, "404 under +c", LINE, numeric("404"))
            .await?;
        net.irc_send(alice, "MODE #par -c").await?;

        // Operators.
        let alice_server = server_name(net, &mut lines, alice).await?;
        let op_server = server_name(net, &mut lines, op).await?;
        let (oper, oper_password) = TEST_OPER;
        net.irc_send(op, &format!("OPER {oper} {oper_password}"))
            .await?;
        lines.expect(net, op, "381", LINE, numeric("381")).await?;
        net.irc_send(op, &format!("STATS u {alice_server}")).await?;
        lines
            .expect(net, op, "remote 242", LINE, numeric("242"))
            .await?;
        lines.expect(net, op, "219", LINE, numeric("219")).await?;
        net.irc_send(op, &format!("TRACE {alice_server}")).await?;
        lines.expect(net, op, "262", LINE, numeric("262")).await?;
        net.irc_send(alice, &format!("TIME {op_server}")).await?;
        lines
            .expect(net, alice, "remote 391", LINE, numeric("391"))
            .await?;
        net.irc_send(alice, "WHOIS op op").await?;
        lines
            .expect(net, alice, "313", LINE, numeric("313"))
            .await?;
        lines
            .expect(net, alice, "remote 317", LINE, numeric("317"))
            .await?;
        net.irc_send(op, "JUPE +jupe.example * 3600 :juped").await?;
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        net.irc_send(op, "JUPE").await?;
        lines
            .expect(net, op, "282 jupe.example", LINE, |l| {
                l.command == "282" && l.params.get(1).is_some_and(|s| s == "jupe.example")
            })
            .await?;
        let members: Vec<String> = ctx.topology.members().into_iter().map(|m| m.name).collect();
        let admin = ctx.net.network_admin()?;
        let mut config = admin.config(&members, 1)?;
        config.nick_jupes = vec!["juped".to_string()];
        let r = ctx
            .net
            .propose_network_config(&alice_on, admin.sign(config))
            .await?;
        ensure!(
            r.is_confirmed() || r.id().is_some(),
            "nick jupe config: {r:?}"
        );
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        net.irc_send(bob, "NICK juped").await?;
        lines
            .expect(net, bob, "433 for a juped nick", LINE, |l| {
                l.command == "433" && l.params.get(1).is_some_and(|n| n == "juped")
            })
            .await?;

        // Split: `#ride` is older on alice's side; bob joins it later on his and is a Net Rider at the heal.
        ctx.net.partition(vec![a.to_vec(), b.to_vec()]).await?;
        ctx.sleep(2 * ircu3_core::rules::PARTITION_SETTLE_MS)
            .await?;
        let net = ctx.net.as_mut();
        lines
            .expect(net, alice, "bob's split QUIT", LINE, |l| {
                l.command == "QUIT" && prefix_nick(l) == Some("bob")
            })
            .await?;
        net.irc_send(alice, "JOIN #ride").await?;
        lines
            .expect(
                net,
                alice,
                "own JOIN #ride",
                LINE,
                from("alice", "JOIN", "#ride", None),
            )
            .await?;
        net.irc_send(alice, "MODE #ride +i").await?;
        ctx.sleep(SPLIT_GAP_MS).await?;
        let net = ctx.net.as_mut();
        net.irc_send(bob, "JOIN #ride").await?;
        lines
            .expect(
                net,
                bob,
                "bob's JOIN #ride",
                LINE,
                from("bob", "JOIN", "#ride", None),
            )
            .await?;
        net.irc_send(bob, "PRIVMSG #par :during the split").await?;
        ctx.sleep(1_000).await?;
        ctx.net.heal().await?;
        let net = ctx.net.as_mut();
        lines
            .expect(net, bob, "the Net Rider KICK", LINE, |l| {
                l.command == "KICK"
                    && l.params.first().is_some_and(|c| c == "#ride")
                    && l.params.get(1).is_some_and(|n| n == "bob")
                    && l.params.last().is_some_and(|r| r == "Net Rider")
            })
            .await?;
        lines
            .expect(
                net,
                alice,
                "bob back in #par",
                LINE,
                from("bob", "JOIN", "#par", None),
            )
            .await?;
        net.irc_send(alice, "PRIVMSG #par :healed").await?;
        lines
            .expect(
                net,
                bob,
                "chat after the heal",
                LINE,
                from("alice", "PRIVMSG", "#par", Some("healed")),
            )
            .await?;
        ctx.wait_converged().await?;
        let clients = vec![
            (alice_on, alice),
            (carol_on, carol),
            (bob_on, bob),
            (op_on, op),
        ];
        wait_views_converged(ctx.net.as_mut(), &clients, VIEWS).await
    }
);
