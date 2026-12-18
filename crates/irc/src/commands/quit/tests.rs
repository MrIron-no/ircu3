//! `QUIT` tests, on the `channel` harness ([`crate::commands::tests::channel`]).

use crate::commands::tests::channel::*;

#[test]
fn quit_reason_is_signed_off_when_the_user_cannot_speak_somewhere() {
    let (mut h, a, b) = muted_bob();
    h.send(b, "QUIT :bye");
    assert_eq!(
        h.take(a),
        vec![":bob!bob@192.0.2.2 QUIT :Signed off".to_string()]
    );
    // Once nothing mutes the user, the reason is kept.
    let (mut h, a, b) = muted_bob();
    h.cmd(a, "MODE #c -m");
    h.cmd(a, "MODE #d -b bob!*@*");
    h.take(a);
    h.send(b, "QUIT :bye");
    assert_eq!(
        h.take(a),
        vec![":bob!bob@192.0.2.2 QUIT :Quit: bye".to_string()]
    );
}
