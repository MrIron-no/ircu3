//! IRCv3 extras beyond IRCu, applied only while the signed network config switches them on
//! (`NetFeatures`, all off by default: the opt-in rule): bot mode (`UserModeChange::Bot`,
//! <https://ircv3.net/specs/extensions/bot-mode>) and `setname` (`UserRealname`,
//! <https://ircv3.net/specs/extensions/setname>).

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::netconfig::{NetConfig, NetFeatures, NetMember, NetRole};
use ircu3_core::rules;
use ircu3_core::state::{State, UserModes};

const ALICE: SessionId = SessionId(0xa1);

fn ev(wall_ms: u64, payload: Payload) -> Event {
    Event {
        origin: OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        seq: wall_ms,
        stamp: Stamp {
            wall_ms,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        session: Some((ALICE, Generation(0))),
        payload,
    }
}

fn config(features: NetFeatures) -> NetConfig {
    NetConfig {
        version: 1,
        name: "net".into(),
        admin_key: [0; 32],
        members: vec![NetMember {
            id: ServerId(1),
            name: "s1".into(),
            role: NetRole::Hub,
            votes: 1,
            address: Some("s1:7000".into()),
            cert_sha256: vec!["ab".repeat(32)],
            key_sha256: Vec::new(),
            client_address: None,
        }],
        links: vec![],
        features,
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

/// A state with alice introduced, under a network config with `features` (`None`: no config).
fn state(features: Option<NetFeatures>) -> State {
    let mut s = State::new();
    s.network = features.map(config);
    let intro = Payload::UserIntroduce {
        account_id: 0,
        account_flags: 0,
        session: ALICE,
        nick: "alice".into(),
        ident: "a".into(),
        host: "a.example".into(),
        ip: "192.0.2.1".into(),
        realname: "Alice".into(),
        account: None,
        umodes: UserModes::default(),
        tls: false,
        invisible: false,
    };
    apply(&mut s, &ev(10, intro));
    s
}

fn bot(on: bool) -> Payload {
    Payload::UserMode {
        session: ALICE,
        changes: vec![UserModeChange::Bot { on }],
    }
}

fn realname(text: &str) -> Payload {
    Payload::UserRealname {
        session: ALICE,
        realname: text.into(),
    }
}

#[test]
fn features_default_off() {
    assert_eq!(rules::features(&State::new()), NetFeatures::default());
    let f = NetFeatures::default();
    assert!(!(f.setname || f.bot_mode || f.monitor || f.standard_replies || f.sts));
}

#[test]
fn bot_mode_needs_the_network_feature() {
    let on = NetFeatures {
        bot_mode: true,
        ..NetFeatures::default()
    };
    for (features, expect) in [
        (None, false),
        (Some(NetFeatures::default()), false),
        (Some(on), true),
    ] {
        let mut s = state(features);
        apply(&mut s, &ev(20, bot(true)));
        assert_eq!(s.users[&ALICE].bot, expect, "{features:?}");
    }
    let mut s = state(Some(on));
    apply(&mut s, &ev(20, bot(true)));
    apply(&mut s, &ev(30, bot(false)));
    assert!(!s.users[&ALICE].bot);
}

#[test]
fn realname_changes_need_the_network_feature() {
    let on = NetFeatures {
        setname: true,
        ..NetFeatures::default()
    };
    for (features, expect) in [
        (None, "Alice"),
        (Some(NetFeatures::default()), "Alice"),
        (Some(on), "Alice Liddell"),
    ] {
        let mut s = state(features);
        apply(&mut s, &ev(20, realname("Alice Liddell")));
        assert_eq!(s.users[&ALICE].realname, expect, "{features:?}");
    }
}
