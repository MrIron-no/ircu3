//! User apply rules: `UserIntroduce`, `UserAccount`, `UserSilence`, `UserRealname`, `UserAddress`, `UserTlsFingerprint`
//! and the user modes after `+i`. Called from `apply` once the generation fence, membership and the owner's-server
//! check have passed.
//!
//! **Authority model.** A user's own modes, account and SILENCE list are changed only by events from the server that
//! owns the user (rule 4 of `apply`). That server's irc layer enforces IRCu's `set_user_mode` rules for
//! its client (which modes a client may set itself); apply enforces only what must hold on every node: operator
//! status (`UserModeChange::Oper`) is taken only from the owner's exact origin (`User::owner`, server
//! and incarnation, which checked `OPER` against its `[[oper]]` entry or took the grant from the account backend) and
//! only for a class the applied network config defines (privileges are never stored: `rules::oper_authority`
//! resolves them live); `+x` needs the network's `HOST_HIDING`; there is no `-x` and no `-z`; an account is set
//! once and never renamed or cleared (IRCu's account rules, a Hydra session's included). When a network config is accepted or a
//! merge applies, [`sweep_oper_grants`] removes the `OperGrant::Oper` grants whose class is gone (service grants
//! stay).

use crate::apply;
use crate::event::{Event, SilenceChange, UserModeChange};
use crate::ids::SessionId;
use crate::oper::OperGrant;
use crate::p10::UserOpMode;
use crate::rules;
use crate::state::{AccountMeta, State, User, UserModes};

/// `UserIntroduce`: as `UserRegister` (`apply::user_connect`, which settles a nick collision by the IP too), plus the
/// IP, the account's id and flags (`account` is the name with them), the user modes after `+i` and `+z` from `tls`.
/// The shown `+o` (`UserModes::pseudo_oper`) is kept only from a service member (a pseudo-user).
/// A user an active G-line matches at the event's stamp is not introduced (ircu2 refuses it at connect and kills it
/// at a burst).
///
/// The account (here, in `HydraIntroduce` and in `UserRegister`) is stored as given, unlike `UserAccount` and the P10 border, which take only a name that passes
/// [`rules::valid_account`]. Applying that check here changes replicated behaviour and belongs to the next rules
/// version; until then the node that creates an introduction checks it (`introduction_account` and the service
/// members' refusal in `ircu3-node`).
///
/// A TLS fingerprint `UserTlsFingerprint` recorded for `session` before (rules version 2) stays the user's when the
/// user is created here with `+z`; otherwise it is dropped.
#[allow(clippy::too_many_arguments)]
pub(crate) fn introduce(
    state: &mut State,
    event: &Event,
    session: SessionId,
    nick: &str,
    ident: &str,
    host: &str,
    ip: &str,
    realname: &str,
    account: Option<(&str, AccountMeta)>,
    umodes: UserModes,
    tls: bool,
    invisible: bool,
) {
    if state.users.contains_key(&session) {
        return;
    }
    create_user(
        state, event, session, nick, ident, host, ip, realname, account, umodes, tls, invisible,
    );
    if state.tls_fingerprints.contains_key(&session)
        && !state.users.get(&session).is_some_and(|u| u.umodes.tls)
    {
        state.tls_fingerprints.remove(&session);
    }
}

/// The user of [`introduce`], unless an active G-line matches it.
#[allow(clippy::too_many_arguments)]
fn create_user(
    state: &mut State,
    event: &Event,
    session: SessionId,
    nick: &str,
    ident: &str,
    host: &str,
    ip: &str,
    realname: &str,
    account: Option<(&str, AccountMeta)>,
    umodes: UserModes,
    tls: bool,
    invisible: bool,
) {
    let (account, account_meta) = (
        account.map(|(a, _)| a),
        account.map(|(_, m)| m).unwrap_or_default(),
    );
    let candidate = User {
        nick: nick.to_owned(),
        ident: ident.to_owned(),
        host: host.to_owned(),
        owner: event.origin,
        generation: crate::ids::Generation(0),
        realname: realname.to_owned(),
        account: account.map(str::to_owned),
        away: None,
        channels: Default::default(),
        invisible,
        nick_ts: event.stamp,
        hydra: None,
        ip: ip.to_owned(),
        umodes,
        oper: None,
        silence: Vec::new(),
        resume: None,
        bot: false,
        account_meta,
        connected_ms: event.stamp.wall_ms,
    };
    if glined(state, &candidate, event.stamp.wall_ms) {
        return;
    }
    apply::user_connect(
        state, event, session, nick, ident, host, ip, realname, account, invisible,
    );
    let host_hiding = rules::settings(state).host_hiding;
    // The shown `+o` of a pseudo-user: only a service member's (its grant's `umodes` was checked by `service::check`).
    let pseudo_oper_ok = state
        .network
        .as_ref()
        .is_some_and(|n| crate::service::is_service(n, event.origin.server));
    if let Some(user) = state.users.get_mut(&session) {
        user.ip = ip.to_owned();
        user.account_meta = account_meta;
        user.umodes = UserModes {
            tls,
            hidden_host: umodes.hidden_host && host_hiding,
            pseudo_oper: umodes.pseudo_oper && pseudo_oper_ok,
            ..umodes
        };
        state.user_index.set(session, ip, &user.host);
    }
}

/// Some active G-line matches `user` at `now_ms` ([`rules::gline_matches`], [`rules::gline_active`]).
pub(crate) fn glined(state: &State, user: &User, now_ms: u64) -> bool {
    state.glines.find_user(user, now_ms).is_some()
}

/// One `UserModeChange` of `session` (not `Invisible`, which `apply_channel::user_mode` applies at every
/// version).
pub(crate) fn mode_change(
    state: &mut State,
    event: &Event,
    session: SessionId,
    change: &UserModeChange,
) {
    let host_hiding = rules::settings(state).host_hiding;
    let bot_mode = rules::features(state).bot_mode;
    let class_ok = match change {
        UserModeChange::Oper { grant } => grant_ok(state, event, grant),
        _ => false,
    };
    let Some(user) = state.users.get_mut(&session) else {
        return;
    };
    let m = &mut user.umodes;
    match change.clone() {
        UserModeChange::Invisible { on } => user.invisible = on,
        UserModeChange::Oper { grant } => {
            if event.origin == user.owner && class_ok {
                user.oper = Some(grant);
            }
        }
        UserModeChange::Deoper => {
            user.oper = None;
            user.umodes.pseudo_oper = false;
        }
        UserModeChange::Wallops { on } => m.wallops = on,
        UserModeChange::Deaf { on } => m.deaf = on,
        UserModeChange::Debug { on } => m.debug = on,
        UserModeChange::BlockUnauth { on } => m.block_unauth = on,
        UserModeChange::HiddenHost { on } => m.hidden_host |= on && host_hiding,
        UserModeChange::HideIdle { on } => m.hide_idle = on,
        UserModeChange::CommonChans { on } => m.common_chans = on,
        UserModeChange::ChServ { on } => m.chserv = on,
        UserModeChange::Bot { on } => user.bot = on && bot_mode,
    }
}

/// A grant apply takes (from the owner's exact origin, checked by the caller): well formed, of a class the applied
/// config defines, and an `OperGrant::Oper` names the emitting server as its `node`.
fn grant_ok(state: &State, event: &Event, grant: &OperGrant) -> bool {
    let node_ok = match grant {
        OperGrant::Oper { node, .. } => *node == event.origin.server,
        OperGrant::Service { .. } => true,
        // Only a service member's user `OPMODE` gives one (`user_opmode`).
        OperGrant::ServiceMember { .. } => false,
    };
    node_ok && grant.is_well_formed() && rules::oper_class_exists(state, grant.class())
}

/// A user `OPMODE` (ircu2 `m_opmode.c` `ms_opmode` 167-222) of `target`, by an authority the caller checked (a uworld
/// server over P10, a service member's server): `+o` makes a user who is no operator one of `grant` (network-wide,
/// never removed by the ircd at logout); an operator keeps the grant it has, except that a service member's
/// `OperGrant::ServiceMember` is re-classed by the same member's `+o`. `-o` removes any operator grant. `+x` hides the host of a user with an account (`IsAccount(dptr) && !HasHiddenHost(dptr)`;
/// `hide_hostmask` wants `HOST_HIDING` for the target, here every user's). A target that is gone changes nothing.
pub(crate) fn user_opmode(
    state: &mut State,
    event: &Event,
    target: SessionId,
    mode: UserOpMode,
    grant: OperGrant,
) {
    let Some(user) = state.users.get_mut(&target) else {
        return;
    };
    match mode {
        UserOpMode::Oper => {
            let reclass = match (&user.oper, &grant) {
                (
                    Some(OperGrant::ServiceMember { by: had, .. }),
                    OperGrant::ServiceMember { by, .. },
                ) => had == by,
                _ => false,
            };
            if user.oper.is_none() || reclass {
                user.oper = Some(grant);
            }
        }
        UserOpMode::Deoper => {
            user.oper = None;
            user.umodes.pseudo_oper = false;
        }
        UserOpMode::HideHost => {
            if user.account.is_some() {
                mode_change(
                    state,
                    event,
                    target,
                    &UserModeChange::HiddenHost { on: true },
                );
            }
        }
    }
}

/// Every `OperGrant::Oper` whose class the applied network config no longer defines is
/// removed (the user is de-opered on every node alike, without an event). `OperGrant::Service` grants are never
/// removed by the ircd (their privileges follow the live class: none while it is gone). Run when a network config is
/// accepted and after a merge.
pub(crate) fn sweep_oper_grants(state: &mut State) {
    let classes = rules::oper_classes(state).into_owned();
    for user in state.users.values_mut() {
        if let Some(OperGrant::Oper { class, .. }) = &user.oper
            && !classes.iter().any(|c| &c.name == class)
        {
            user.oper = None;
        }
    }
}

/// `UserAddress`: the owner's server (rule 4) took the session over on a
/// connection from `host` and `ip`, which become the user's (an empty host changes nothing). The displayed host
/// follows (`rules::displayed_host`: a hidden host stays hidden).
pub(crate) fn address(state: &mut State, session: SessionId, host: &str, ip: &str) {
    if host.is_empty() {
        return;
    }
    if let Some(user) = state.users.get_mut(&session) {
        host.clone_into(&mut user.host);
        ip.clone_into(&mut user.ip);
        state.user_index.set(session, ip, host);
    }
}

/// `UserTlsFingerprint` (rules version 2): `session`'s TLS client certificate fingerprint becomes `fingerprint`
/// (`None` removes it). For an existing user (whose owner's server sent it, rule 4) a fingerprint applies only with
/// `+z`; for a session not introduced yet it is recorded for the introduction that follows (which keeps it only for a
/// user it creates with `+z`). A fingerprint that is not well formed changes nothing.
pub(crate) fn tls_fingerprint(state: &mut State, session: SessionId, fingerprint: Option<&str>) {
    if !rules::tls_fingerprints(state)
        || fingerprint.is_some_and(|f| !rules::valid_tls_fingerprint(f))
    {
        return;
    }
    match (state.users.get(&session), fingerprint) {
        (_, None) => {
            state.tls_fingerprints.remove(&session);
        }
        (Some(u), Some(_)) if !u.umodes.tls => {}
        (_, Some(f)) => {
            state.tls_fingerprints.insert(session, f.to_owned());
        }
    }
}

/// `UserRealname` (IRCv3 `setname`): the realname becomes `realname`, while the network config has
/// `features.setname` on.
pub(crate) fn realname(state: &mut State, session: SessionId, realname: &str) {
    if !rules::features(state).setname {
        return;
    }
    if let Some(user) = state.users.get_mut(&session) {
        user.realname = realname.to_owned();
    }
}

/// `UserAccount`, as ircu2's `ms_account` (`m_account.c` 140-186): a user without an account takes
/// `account` if [`rules::valid_account`] (164-169: longer than `ACCOUNTLEN` is ignored), with a non-zero `id`
/// (171-175); a user with an account keeps it: another name changes nothing (147-150), the same name brings a first
/// non-zero `id` (151-156), a different non-zero one changes nothing (157-160). `flags` replace the account's flags
/// when given (182-186). There is no logout.
pub(crate) fn account(
    state: &mut State,
    session: SessionId,
    account: &str,
    id: u64,
    flags: Option<u64>,
) {
    let Some(user) = state.users.get_mut(&session) else {
        return;
    };
    match &user.account {
        Some(current) => {
            if current != account {
                return;
            }
            if id != 0 {
                if user.account_meta.id == 0 {
                    user.account_meta.id = id;
                } else if user.account_meta.id != id {
                    return;
                }
            }
        }
        None => {
            if !rules::valid_account(account) {
                return;
            }
            user.account = Some(account.to_owned());
            if id != 0 {
                user.account_meta.id = id;
            }
        }
    }
    if let Some(flags) = flags {
        user.account_meta.flags = flags;
    }
}

/// `UserSilence`: IRCu's `forward_silences` for the user (`m_silence.c` 117-218, [`crate::silence::update`]): each
/// change through `apply_ban` (an addition covered by an entry is dropped, entries it covers go; a removal takes
/// every entry it covers; `~` marks an exception), additions past [`rules::MAX_SILENCE`] entries or
/// [`crate::silence::MAX_SILENCE_LENGTH`] bytes refused. From [`rules::SERVICE_SILENCE_UNCAPPED_RULES`] a service
/// member's pseudo-user has no limits ([`crate::silence::update_remote`]), as ircu2 checks them only for its own users.
pub(crate) fn silence(state: &mut State, session: SessionId, changes: &[SilenceChange]) {
    let uncapped = silence_uncapped(state, session);
    let Some(user) = state.users.get_mut(&session) else {
        return;
    };
    user.silence = if uncapped {
        crate::silence::update_remote(&user.silence, changes).list
    } else {
        crate::silence::update(&user.silence, changes).list
    };
}

/// `session`'s SILENCE list has no limits at `state`'s rules version: it is a service member's pseudo-user and the
/// network runs [`rules::SERVICE_SILENCE_UNCAPPED_RULES`].
pub(crate) fn silence_uncapped(state: &State, session: SessionId) -> bool {
    rules::service_silence_uncapped(state.rules_version)
        && state.users.get(&session).is_some_and(|u| {
            state
                .network
                .as_ref()
                .is_some_and(|n| crate::service::is_service(n, u.owner.server))
        })
}
