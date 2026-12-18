//! `USERHOST` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;

#[test]
fn userhost_entries_with_away_sign() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (_, sb) = h.client(2, "bob");
    h.away(sb, "away");
    assert_eq!(
        h.ask(a, "USERHOST alice nobody bob"),
        vec![format!(
            ":{S} 302 alice :alice=+alice@192.0.2.1 bob=-bob@192.0.2.2"
        )]
    );
    assert_eq!(
        h.ask(a, "USERHOST nobody"),
        vec![format!(":{S} 302 alice :")]
    );
}

#[test]
fn userhost_looks_at_five_nicks_at_most() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "bob");
    let lines = h.ask(a, "USERHOST n1 n2 n3 n4 alice bob");
    assert_eq!(
        lines,
        vec![format!(":{S} 302 alice :alice=+alice@192.0.2.1")]
    );
}

// ---- Hidden hosts and operators (`m_userhost.c` `userhost_formatter` 96-111) ----

mod v6 {
    use crate::commands::tests::oper::{H, S, server_cfg};

    /// A hidden host (`+x` with an account) shows the hidden host to everyone but the user itself, operators included
    /// ("Do not *EVER* change this to give opers the real host").
    #[test]
    fn hidden_hosts_show_to_everyone_but_the_user_itself() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let b = h.client(2, "bob");
        let o = h.oper(3, "op");
        h.hide_host(b, "Bob");
        assert_eq!(
            h.ask(a, "USERHOST bob"),
            vec![format!(":{S} 302 alice :bob=+bob@Bob.users.undernet.org")]
        );
        assert_eq!(
            h.ask(o, "USERHOST bob"),
            vec![format!(":{S} 302 op :bob=+bob@Bob.users.undernet.org")]
        );
        assert_eq!(
            h.ask(b, "USERHOST bob"),
            vec![format!(":{S} 302 bob :bob=+bob@192.0.2.2")]
        );
    }

    /// `*` marks an operator the asker may see as one (`SeeOper`).
    #[test]
    fn operators_are_marked() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        h.oper(3, "op");
        assert_eq!(
            h.ask(a, "USERHOST op alice"),
            vec![format!(
                ":{S} 302 alice :op*=+op@192.0.2.3 alice=+alice@192.0.2.1"
            )]
        );
    }
}
