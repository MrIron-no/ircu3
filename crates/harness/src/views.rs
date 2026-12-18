//! [`wait_views_converged`]: waits until what IRC clients were told adds up to what their servers
//! say they should see.
//!
//! **Definition.** A set of clients, each `(node, client)`, has converged views when, in one poll:
//!
//! 1. every distinct node of the set answers `/state` and all of them report the same
//!    `state_hash` (they agree on the merged state);
//! 2. for every client, its `ClientModel` (fed every line it received, `Network::irc_model`)
//!    equals the projection the server itself sends diffs towards:
//!    `ComparableView::from(&irc::view::project(state, visible, me))`, where `state` and
//!    `visible` come from the client's node's `/state` (`visible` falls back to `reachable` for
//!    nodes that do not report it), and `me` is the session in `state` owned by that node's server
//!    whose nick casefolds (rfc1459) to the model's nick. A client with no such session, or whose
//!    node has none for it, has not converged.
//!
//! The comparison covers what a client can learn from the wire (`ComparableView`): own nick, and
//! per channel members with status, topic text, boolean modes, key, limit, bans and excepts.
//!
//! **Channel modes.** A `JOIN` burst carries no channel modes or lists (§4.2): a real client asks.
//! So for each channel whose modes, bans or excepts differ between a client's model and its
//! projection, the client sends `MODE #c`, `MODE #c b` and `MODE #c e`, at most once per
//! [`MODE_QUERY_INTERVAL_MS`] per channel. Replies only update the model; nothing is drained,
//! so the scenario still sees every line through `Network::irc_lines`.
//!
//! Polls every [`VIEWS_POLL_MS`] of backend time (`Network::sleep`). On timeout the error names
//! each client that differs, with its model and its projection.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::bail;
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::State;
use ircu3_irc::client_model::{ComparableChannel, ComparableView};
use ircu3_irc::view::project;

use crate::irc_client::ClientId;
use crate::network::{Network, NodeState};

/// Poll interval of [`wait_views_converged`] (backend time).
pub const VIEWS_POLL_MS: u64 = 200;
/// Least backend time between two mode queries of the same client and channel.
pub const MODE_QUERY_INTERVAL_MS: u64 = 1_000;

/// The session of the user owned by `server` whose nick casefolds to `nick`'s.
pub fn session_of(state: &State, server: ServerId, nick: &str) -> Option<SessionId> {
    let want = casefold_rfc1459(nick);
    state
        .users
        .iter()
        .find(|(_, u)| u.owner.server == server && casefold_rfc1459(&u.nick) == want)
        .map(|(id, _)| *id)
}

/// What the client called `nick` on the node that reported `node` should see; `None` if that
/// node holds no such session (see module docs).
pub fn expected_view(node: &NodeState, nick: &str) -> Option<ComparableView> {
    let visible: BTreeSet<ServerId> = if node.visible.is_empty() {
        node.reachable.iter().copied().collect()
    } else {
        node.visible.iter().copied().collect()
    };
    expected_view_in(&node.state, &visible, node.server_id, nick)
}

/// [`expected_view`] from its parts: the projection for the session `server` owns under `nick`.
pub fn expected_view_in(
    state: &State,
    visible: &BTreeSet<ServerId>,
    server: ServerId,
    nick: &str,
) -> Option<ComparableView> {
    let me = session_of(state, server, nick)?;
    project(state, visible, me).map(|shown| ComparableView::from(&shown))
}

/// Channels (casefolded keys) whose modes or lists differ between `model` and `expected`, among
/// those both have: the ones a mode query can fix.
pub fn channels_needing_mode_query(
    model: &ComparableView,
    expected: &ComparableView,
) -> Vec<String> {
    let lists = |c: &ComparableChannel| (c.modes.clone(), c.bans.clone(), c.excepts.clone());
    expected
        .channels
        .iter()
        .filter(|(key, want)| {
            model
                .channels
                .get(*key)
                .is_some_and(|have| lists(have) != lists(want))
        })
        .map(|(key, _)| key.clone())
        .collect()
}

/// Waits until the views of `clients` (`(node, client)` pairs) have converged as defined in the
/// module docs, or `timeout` of backend time passed.
pub async fn wait_views_converged(
    net: &mut dyn Network,
    clients: &[(String, ClientId)],
    timeout: Duration,
) -> anyhow::Result<()> {
    let budget = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    let mut waited = 0u64;
    let mut queried: BTreeMap<(ClientId, String), u64> = BTreeMap::new();
    loop {
        let mut problems = Vec::new();
        let mut states: BTreeMap<&str, NodeState> = BTreeMap::new();
        for (node, _) in clients {
            if !states.contains_key(node.as_str()) {
                match net.state(node).await {
                    Ok(s) => {
                        states.insert(node, s);
                    }
                    Err(e) => problems.push(format!("{node}: /state failed: {e:#}")),
                }
            }
        }
        let hashes: BTreeSet<&str> = states.values().map(|s| s.state_hash.as_str()).collect();
        if hashes.len() > 1 {
            problems.push(format!("nodes disagree: {} state hashes", hashes.len()));
        }
        for (node, client) in clients {
            let Some(s) = states.get(node.as_str()) else {
                continue;
            };
            let model = net.irc_model(*client).await?;
            let Some(expected) = expected_view(s, &model.nick) else {
                problems.push(format!(
                    "{client:?}@{node}: no session for nick {:?} on {node}",
                    model.nick
                ));
                continue;
            };
            if model == expected {
                continue;
            }
            for chan in channels_needing_mode_query(&model, &expected) {
                let last = queried.get(&(*client, chan.clone()));
                if last.is_none_or(|t| waited >= t + MODE_QUERY_INTERVAL_MS) {
                    for q in [
                        format!("MODE {chan}"),
                        format!("MODE {chan} b"),
                        format!("MODE {chan} e"),
                    ] {
                        net.irc_send(*client, &q).await?;
                    }
                    queried.insert((*client, chan), waited);
                }
            }
            problems.push(format!(
                "{client:?}@{node}:\n  model:    {model:?}\n  expected: {expected:?}"
            ));
        }
        if problems.is_empty() {
            return Ok(());
        }
        if waited >= budget {
            bail!(
                "client views not converged after {timeout:?}:\n{}",
                problems.join("\n")
            );
        }
        net.sleep(VIEWS_POLL_MS).await?;
        waited += VIEWS_POLL_MS;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ircu3_core::state::{ChannelModes, Membership};

    fn chan(key: Option<&str>, bans: &[&str]) -> ComparableChannel {
        ComparableChannel {
            members: BTreeMap::from([("alice".to_string(), Membership::default())]),
            topic: None,
            modes: ChannelModes {
                key: key.map(str::to_string),
                ..ChannelModes::default()
            },
            bans: bans.iter().map(|b| b.to_string()).collect(),
            excepts: BTreeSet::new(),
            was_deljoins: false,
            tls_insecure: false,
        }
    }

    fn view(channels: Vec<(&str, ComparableChannel)>) -> ComparableView {
        ComparableView {
            nick: "alice".into(),
            channels: channels
                .into_iter()
                .map(|(k, c)| (k.to_string(), c))
                .collect(),
        }
    }

    fn user(nick: &str, server: u32, channels: &[&str]) -> ircu3_core::state::User {
        use ircu3_core::ids::{Generation, Incarnation, OriginId};
        ircu3_core::state::User {
            nick: nick.to_string(),
            ident: format!("~{nick}"),
            host: "h".to_string(),
            owner: OriginId {
                server: ServerId(server),
                incarnation: Incarnation(1),
            },
            generation: Generation(0),
            realname: String::new(),
            account: None,
            away: None,
            channels: channels.iter().map(|c| c.to_string()).collect(),
            invisible: false,
            nick_ts: ircu3_core::hlc::Stamp::ZERO,
            hydra: None,
            ip: String::new(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: 0,
        }
    }

    /// alice (server 1) and bob (server 2) in `#c`, alice op, key "k".
    fn state() -> State {
        use ircu3_core::hlc::Stamp;
        use ircu3_core::ids::Incarnation;
        let mut s = State::default();
        s.users.insert(SessionId(1), user("Alice", 1, &["#c"]));
        s.users.insert(SessionId(2), user("bob", 2, &["#c"]));
        s.users.insert(SessionId(3), user("carol", 2, &[]));
        let op = Membership {
            op: true,
            voice: false,
            delayed: false,
        };
        s.channels.insert(
            "#c".to_string(),
            ircu3_core::state::Channel {
                name: "#c".to_string(),
                created: Stamp {
                    wall_ms: 1,
                    counter: 0,
                    server: ServerId(1),
                    incarnation: Incarnation(1),
                },
                members: BTreeMap::from([
                    (SessionId(1), op),
                    (SessionId(2), Membership::default()),
                ]),
                modes: ChannelModes {
                    key: Some("k".into()),
                    ..ChannelModes::default()
                },
                topic: None,
                bans: BTreeMap::new(),
                excepts: BTreeMap::new(),
                invites: BTreeSet::new(),
            },
        );
        s
    }

    #[test]
    fn session_is_found_by_casefolded_nick_on_its_own_server() {
        let s = state();
        assert_eq!(session_of(&s, ServerId(1), "alice"), Some(SessionId(1)));
        assert_eq!(session_of(&s, ServerId(1), "ALICE"), Some(SessionId(1)));
        assert_eq!(session_of(&s, ServerId(2), "alice"), None);
        assert_eq!(session_of(&s, ServerId(1), "bob"), None);
    }

    #[test]
    fn expected_view_is_the_projection_for_the_session() {
        let s = state();
        let all = BTreeSet::from([ServerId(1), ServerId(2)]);
        let v = expected_view_in(&s, &all, ServerId(1), "alice").expect("alice");
        assert_eq!(v.nick, "Alice");
        let c = &v.channels["#c"];
        assert_eq!(c.members.len(), 2);
        assert!(c.members["Alice"].op);
        // The key is compared by presence only (`ComparableView`).
        assert_eq!(c.modes.key.as_deref(), Some("*"));
        // bob's server invisible: alice sees only herself.
        let v = expected_view_in(&s, &BTreeSet::from([ServerId(1)]), ServerId(1), "alice")
            .expect("alice");
        assert_eq!(v.channels["#c"].members.len(), 1);
        // carol is in no channel.
        let v = expected_view_in(&s, &all, ServerId(2), "carol").expect("carol");
        assert!(v.channels.is_empty());
        assert_eq!(expected_view_in(&s, &all, ServerId(2), "nobody"), None);
    }

    #[test]
    fn mode_query_only_for_shared_channels_whose_modes_or_lists_differ() {
        let model = view(vec![
            ("#a", chan(None, &[])),
            ("#b", chan(None, &[])),
            ("#c", chan(Some("k"), &[])),
            ("#d", chan(None, &[])),
        ]);
        let expected = view(vec![
            ("#a", chan(Some("k"), &[])),
            ("#b", chan(None, &["*!*@x"])),
            ("#c", chan(Some("k"), &[])),
            ("#e", chan(Some("k"), &[])),
        ]);
        assert_eq!(channels_needing_mode_query(&model, &expected), ["#a", "#b"]);
    }
}
