//! S-lines at the border: there is no P10 spam filter, so an `SL` from the P10 side is ignored (nothing is replicated)
//! and counted in `STATS s`. The spam filter is a service member (`server/sline.rs`); its flow is covered by the
//! simulator (`crates/sim/tests/services.rs`).

use ircu3_core::sline::SlineConfig;

use super::*;

/// The signed config again, as `version`, with `sline`.
fn set_sline(b: &mut B, version: u64, sline: Option<SlineConfig>) {
    let mut config = b.server.state().network.clone().expect("config");
    config.version = version;
    config.sline = sline;
    b.propose(1 << 40 | version, config);
    assert_eq!(
        b.server.state().network.as_ref().map(|n| n.version),
        Some(version)
    );
}

/// What `STATS s` lists.
fn stats_s(b: &B) -> Vec<String> {
    b.server
        .slines_report(S, "op")
        .iter()
        .map(|l| {
            String::from_utf8(l.format().expect("formats"))
                .expect("utf8")
                .trim_end()
                .to_string()
        })
        .collect()
}

/// An `SL` from any P10 server, with or without the `[sline]` table, changes nothing and is not a protocol
/// violation; the border counts it.
#[test]
fn a_p10_sline_is_ignored_and_counted() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer("Az SL + 1767225000 0 A :off");
    set_sline(&mut b, 2, Some(SlineConfig::default()));
    b.peer("Az SL + 1767225000 0 PC :buy (.*)");
    b.peer("BA SL + 1767225000 0 A :fake");
    b.settle();
    assert!(b.server.state().slines.is_empty());
    assert_eq!(b.server.slines.counters.p10_ignored, 3);
    let stats = stats_s(&b);
    assert!(
        stats.iter().any(|l| l.ends_with(":P10 S-lines Ignored: 3")),
        "{stats:?}"
    );
    assert!(
        stats
            .iter()
            .any(|l| l.ends_with(":spamfilter server configured: none")),
        "{stats:?}"
    );
}
