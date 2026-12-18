//! `NOTICE` tests, on the `user` harness ([`crate::commands::tests::user`]).

use crate::commands::tests::user::*;
use ircu3_core::event::ChanFlag;

#[test]
fn notice_never_answers_about_its_targets() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sb, "#bobs");
    h.mode(sb, "#bobs", vec![m(ChanFlag::NoExternal, true)]);
    h.take(b);
    h.send(a, "NOTICE nobody,#none,#bobs,bob :x");
    assert_eq!(h.take(a), Vec::<String>::new());
    assert_eq!(
        h.take(b),
        vec![":alice!alice@192.0.2.1 NOTICE bob :x".to_string()]
    );
    let _ = sa;
}
