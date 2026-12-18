//! `INFO` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;

#[test]
fn info_lists_the_text_and_dates() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let lines = h.ask(a, "INFO");
    assert_eq!(lines[0], format!(":{S} 371 alice :IRC --"));
    let n = lines.len();
    assert_eq!(n, crate::commands::info::INFO_TEXT.len() + 3);
    assert!(lines[n - 3].starts_with(&format!(
        ":{S} 371 alice :Birth Date: at startup, compile # ircu3-"
    )));
    assert_eq!(
        lines[n - 2],
        format!(":{S} 371 alice :On-line since Thu Jan  1 00:00:00 2026")
    );
    assert_eq!(lines[n - 1], format!(":{S} 374 alice :End of /INFO list."));
    assert_eq!(
        h.ask(a, &format!("INFO {S}")),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
}
