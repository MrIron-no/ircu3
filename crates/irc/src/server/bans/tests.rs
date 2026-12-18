use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, ServerId};
use ircu3_core::rules;
use proptest::prelude::*;

use super::*;

#[test]
fn auto_reasons_go_to_sno_auto() {
    assert_eq!(gline_mask_bits("AUTO: drones"), SNO_AUTO);
    assert_eq!(gline_mask_bits("auto"), SNO_AUTO);
    assert_eq!(gline_mask_bits("spam"), SNO_GLINE);
    assert_eq!(gline_mask_bits("AUT"), SNO_GLINE);
}

/// The observation as it was before it followed changes: compare every G-line, then remember all of them.
fn reference_observe(
    seen: &mut BTreeMap<String, SeenGline>,
    glines: &Glines,
    notices: &mut Vec<(u32, String)>,
) {
    for (key, g) in glines.iter() {
        let who = g.set_by.clone();
        match seen.get(key) {
            None => notices.push((
                gline_mask_bits(&g.reason),
                text::gline_adding(
                    &who,
                    g.active,
                    g.badchan,
                    &bans::gline_mask(g),
                    g.expire_ms / 1000,
                    &g.reason,
                ),
            )),
            Some(old) if old.lastmod != g.lastmod => notices.push(modify_notice(&who, old, g)),
            _ => {}
        }
    }
    *seen = glines
        .iter()
        .map(|(k, g)| (k.clone(), seen_of(g)))
        .collect();
}

/// A step: change the G-lines (set a mask, remove one, swap in a record with the same `lastmod`), go back to an
/// earlier copy (a rewind), or observe.
#[derive(Debug, Clone)]
enum Step {
    Set {
        mask: usize,
        reason: usize,
        expire: u64,
        lastmod: u64,
        active: bool,
    },
    Remove(usize),
    SameLastmod(usize),
    Checkpoint,
    Rewind,
    Observe,
}

const MASKS: [&str; 6] = [
    "*@a.example",
    "*@A.EXAMPLE",
    "~u@10.0.0.0/8",
    "#bad",
    "$Rbot*",
    "x@*.b",
];
const REASONS: [&str; 3] = ["AUTO: drones", "spam", "Auto x"];

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        6 => (0..MASKS.len(), 0..REASONS.len(), 1u64..4, 0u64..4, any::<bool>()).prop_map(
            |(mask, reason, expire, lastmod, active)| Step::Set { mask, reason, expire, lastmod, active }
        ),
        1 => any::<usize>().prop_map(Step::Remove),
        1 => any::<usize>().prop_map(Step::SameLastmod),
        1 => Just(Step::Checkpoint),
        1 => Just(Step::Rewind),
        3 => Just(Step::Observe),
    ]
}

fn stamp(wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(1),
        incarnation: Incarnation(1),
    }
}

proptest! {
    /// Following the changes gives the notices, and the observation, of comparing every G-line each time; also
    /// across rewinds to earlier copies, removals and records replaced under the same `lastmod`.
    #[test]
    fn following_changes_notices_as_comparing_everything(steps in prop::collection::vec(step(), 0..40)) {
        let mut glines = Glines::new();
        let mut checkpoint = glines.clone();
        let (mut seen, mut version, mut notices) = (BTreeMap::new(), 0, Vec::new());
        let (mut want_seen, mut want_notices) = (BTreeMap::new(), Vec::new());
        for step in steps {
            match step {
                Step::Set { mask, reason, expire, lastmod, active } => {
                    if let Some(g) = rules::make_gline(
                        MASKS[mask],
                        REASONS[reason],
                        expire * 1000,
                        0,
                        active,
                        "op",
                        stamp(lastmod),
                    ) {
                        glines.insert(g.key(), g);
                    }
                }
                Step::Remove(n) => {
                    if let Some(k) = glines.keys().nth(n % glines.len().max(1)).cloned() {
                        glines.remove(&k);
                    }
                }
                Step::SameLastmod(n) => {
                    if let Some(k) = glines.keys().nth(n % glines.len().max(1)).cloned()
                        && let Some(mut g) = glines.get_mut(&k)
                    {
                        g.reason.push('!');
                        g.expire_ms += 1000;
                    }
                }
                Step::Checkpoint => checkpoint = glines.clone(),
                Step::Rewind => glines = checkpoint.clone(),
                Step::Observe => {
                    version = observe_glines(&mut seen, version, &glines, |g| g.set_by.clone(), &mut notices);
                    reference_observe(&mut want_seen, &glines, &mut want_notices);
                    prop_assert_eq!(&notices, &want_notices);
                    prop_assert_eq!(&seen, &want_seen);
                }
            }
        }
    }
}
