//! REHASH (`m_rehash.c` `mo_rehash`) and the host's `Reconfigure` answer.

use crate::commands::tests::oper::*;
use crate::server::{ServerInput, ServerOutput};

/// Sends `text` from `conn`; the server outputs besides client sends.
fn controls(h: &mut H, conn: crate::server::ConnId, text: &str) -> Vec<ServerOutput> {
    let out = h.server.handle(
        t(h.now_ms),
        ServerInput::ClientBytes {
            conn,
            data: format!("{text}\r\n").into_bytes(),
        },
    );
    let mut rest = Vec::new();
    for o in out {
        match o {
            ServerOutput::ClientSend { conn, data, .. } => {
                h.rx.entry(conn).or_default().extend(data)
            }
            ServerOutput::Rehash { .. }
            | ServerOutput::Restart { .. }
            | ServerOutput::Die { .. } => rest.push(o),
            _ => {}
        }
    }
    rest
}

#[test]
fn rehash_asks_the_host_and_takes_the_new_settings() {
    let mut h = H::ready(server_cfg());
    let u = h.client(1, "user");
    assert!(has(&h.ask(u, "REHASH"), " 481 user "));
    // Local operators have REHASH.
    let l = h.client(2, "loc");
    assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
    h.take(l);
    let out = controls(&mut h, l, "REHASH");
    assert_eq!(out, vec![ServerOutput::Rehash { motd_only: false }]);
    let lines = h.take(l);
    assert!(
        has(&lines, &format!(":{S} 382 loc node.toml :Rehashing")),
        "{lines:?}"
    );
    assert!(
        has(&lines, "*** Notice -- loc is rehashing Server config file"),
        "{lines:?}"
    );
    assert_eq!(
        controls(&mut h, l, "REHASH m"),
        vec![ServerOutput::Rehash { motd_only: true }]
    );
    assert!(has(&h.take(l), " 382 loc :Flushing MOTD cache"));
    assert!(controls(&mut h, l, "REHASH l").is_empty());
    assert!(has(&h.take(l), " 382 loc :Reopening log files"));
    // The host's answer: the new settings; the server keeps its name.
    let mut cfg = server_cfg();
    cfg.server_name = "renamed.testnet".into();
    cfg.his.trace = false;
    cfg.motd = Some(vec!["new motd".into()]);
    h.input(ServerInput::Reconfigure {
        cfg: Box::new(cfg),
        motd_only: false,
    });
    assert_eq!(h.server.config().server_name, S);
    assert!(!h.server.config().his.trace);
    assert!(has(&h.ask(u, "MOTD"), "new motd"));
}

#[test]
fn restart_and_die_need_their_privileges() {
    let mut h = H::ready(server_cfg());
    // The `helper` class has neither RESTART nor DIE.
    let l = h.client(1, "loc");
    assert!(has(&h.ask(l, "OPER helper secret"), " 381 "));
    assert!(controls(&mut h, l, "RESTART").is_empty());
    assert!(has(&h.take(l), " 481 loc "));
    assert!(controls(&mut h, l, "DIE").is_empty());
    assert!(has(&h.take(l), " 481 loc "));
    let o = h.oper(2, "op");
    let u = h.client(3, "user");
    h.take(o);
    assert_eq!(
        controls(&mut h, o, "RESTART"),
        vec![ServerOutput::Restart { by: "op".into() }]
    );
    assert!(has(
        &h.take(o),
        "*** Notice -- Restarting server: received RESTART"
    ));
    assert_eq!(
        controls(&mut h, o, "DIE"),
        vec![ServerOutput::Die { by: "op".into() }]
    );
    assert_eq!(
        h.take(u),
        vec![format!(":{S} NOTICE user :Server Terminating. op")]
    );
}

/// Operator classes: a REHASH that removes an `[[oper]]` entry de-opers this server's users who opered with it (the
/// owner emits the `Deoper`; the client sees `MODE -o` from the server); users of other entries stay operators.
#[test]
fn a_rehash_removing_an_entry_deopers_its_users() {
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    let l = h.client(2, "loc");
    assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
    h.take(o);
    let mut cfg = server_cfg();
    cfg.opers.retain(|b| b.name != "admin");
    h.input(ServerInput::Reconfigure {
        cfg: Box::new(cfg),
        motd_only: false,
    });
    let lines = h.take(o);
    assert!(has(&lines, &format!(":{S} MODE op :-o")), "{lines:?}");
    assert!(!h.server.is_oper(o));
    let state = h.server.state();
    let session = h.server.session_of(o).expect("registered");
    assert_eq!(state.users[&session].oper, None, "replicated");
    assert!(h.server.is_oper(l), "another entry's operator stays");
}

/// A REHASH that changes an entry's class, hosts, password hash, certificate list
/// or scope de-opers its users as a removal does (the grant was checked against what the entry was); a change of
/// another entry de-opers nobody.
#[test]
fn a_rehash_changing_an_entry_deopers_its_users() {
    type Edit = fn(&mut crate::oper::OperBlock);
    let edits: [(&str, Edit); 5] = [
        ("class", |b| b.class = "admin".into()),
        ("hosts", |b| b.hosts = vec!["*@198.51.100.0/24".into()]),
        ("password", |b| b.password_hash = "other".into()),
        ("certs", |b| b.cert_sha256 = vec!["cd".repeat(32)]),
        ("scope", |b| b.scope = Some(vec!["hub1".into()])),
    ];
    for (what, edit) in edits {
        let mut h = H::ready(server_cfg());
        let o = h.oper(1, "op");
        let l = h.client(2, "loc");
        assert!(has(&h.ask(l, "OPER local secret"), " 381 "));
        h.take(o);
        let mut cfg = server_cfg();
        let admin = cfg
            .opers
            .iter_mut()
            .find(|b| b.name == "admin")
            .expect("admin entry");
        edit(admin);
        h.input(ServerInput::Reconfigure {
            cfg: Box::new(cfg),
            motd_only: false,
        });
        let lines = h.take(o);
        assert!(
            has(&lines, &format!(":{S} MODE op :-o")),
            "{what}: {lines:?}"
        );
        assert!(!h.server.is_oper(o), "{what}");
        assert!(
            h.server.is_oper(l),
            "{what}: another entry's operator stays"
        );
    }
    // An unchanged entry (a REHASH re-reading the same file) keeps its operators.
    let mut h = H::ready(server_cfg());
    let o = h.oper(1, "op");
    h.input(ServerInput::Reconfigure {
        cfg: Box::new(server_cfg()),
        motd_only: false,
    });
    assert!(h.server.is_oper(o));
}
