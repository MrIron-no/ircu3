use super::*;

fn sorted(it: impl Iterator<Item = SessionId>) -> Vec<u128> {
    let mut v: Vec<u128> = it.map(|s| s.0).collect();
    v.sort_unstable();
    v
}

fn within(index: &UserIndex, mask: &str) -> Vec<u128> {
    let (m, _) = ipmask::ipmask_parse(mask).expect("mask");
    sorted(index.within(&m))
}

#[test]
fn addresses_and_hosts_find_their_users() {
    let mut index = UserIndex::default();
    for (sid, ip, host) in [
        (1, "192.0.2.1", "a.Example"),
        (2, "192.0.2.200", "b.a.example"),
        (3, "192.0.3.1", "ba.example"),
        (4, "2001:db8::1", "A.EXAMPLE"),
        (5, "", "[x].example"),
        (6, "not-an-ip", "{X}.example"),
    ] {
        index.set(SessionId(sid), ip, host);
    }
    assert_eq!(within(&index, "192.0.2.0/24"), vec![1, 2]);
    assert_eq!(within(&index, "192.0.0.0/16"), vec![1, 2, 3]);
    assert_eq!(within(&index, "192.0.2.1"), vec![1]);
    assert_eq!(within(&index, "192.0.2.1/31"), vec![1]);
    assert_eq!(within(&index, "2001:db8::/32"), vec![4]);
    assert_eq!(within(&index, "*"), vec![1, 2, 3, 4]);
    assert_eq!(within(&index, "0.0.0.0/0"), vec![1, 2, 3]);
    assert_eq!(sorted(index.unknown()), vec![5, 6]);
    assert_eq!(sorted(index.host_is("a.example")), vec![1, 4]);
    assert_eq!(sorted(index.host_is("{x}.example")), vec![5, 6]);
    assert_eq!(sorted(index.host_ends_with(".a.example")), vec![2]);
    assert_eq!(sorted(index.host_ends_with("a.example")), vec![1, 2, 3, 4]);
    assert_eq!(sorted(index.host_ends_with("")), vec![1, 2, 3, 4, 5, 6]);

    index.set(SessionId(1), "2001:db8::2", "c.example");
    index.remove(SessionId(2));
    index.remove(SessionId(99));
    assert_eq!(within(&index, "192.0.2.0/24"), Vec::<u128>::new());
    assert_eq!(within(&index, "2001:db8::/32"), vec![1, 4]);
    assert_eq!(sorted(index.host_is("a.example")), vec![4]);
    assert_eq!(index.inner.of.len(), 5);
}

fn origin(server: u32, incarnation: u64) -> OriginId {
    OriginId {
        server: crate::ids::ServerId(server),
        incarnation: crate::ids::Incarnation(incarnation),
    }
}

fn user_owned_by(owner: OriginId) -> User {
    User {
        nick: "n".into(),
        ident: "u".into(),
        host: "h".into(),
        owner,
        generation: crate::ids::Generation(0),
        realname: String::new(),
        account: None,
        away: None,
        channels: Default::default(),
        invisible: false,
        nick_ts: crate::hlc::Stamp::ZERO,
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

fn counts(index: &UserIndex, users: &BTreeMap<SessionId, User>) -> Vec<(OriginId, usize)> {
    index
        .users_by_owner(users)
        .expect("in step")
        .iter()
        .map(|(o, n)| (*o, *n))
        .collect()
}

#[test]
fn owners_are_counted_per_origin() {
    let mut index = UserIndex::default();
    let mut users = BTreeMap::new();
    for (sid, owner) in [(1, origin(1, 5)), (2, origin(1, 5)), (3, origin(2, 7))] {
        users.insert(SessionId(sid), user_owned_by(owner));
        index.set(SessionId(sid), "", "h");
        index.set_owner(SessionId(sid), owner);
    }
    assert_eq!(
        counts(&index, &users),
        [(origin(1, 5), 2), (origin(2, 7), 1)]
    );
    assert!(index.follows(&users));

    // A promotion moves a user to another owner; a removal forgets it; no count is left at zero.
    index.set_owner(SessionId(3), origin(1, 5));
    users.get_mut(&SessionId(3)).expect("user").owner = origin(1, 5);
    index.remove(SessionId(1));
    users.remove(&SessionId(1));
    assert_eq!(counts(&index, &users), [(origin(1, 5), 2)]);
    assert!(index.follows(&users));
}

#[test]
fn an_index_behind_its_users_gives_no_owner_counts_until_synced() {
    let mut users = BTreeMap::new();
    users.insert(SessionId(1), user_owned_by(origin(3, 1)));
    users.insert(SessionId(2), user_owned_by(origin(4, 1)));
    // A decoded state: the index is empty.
    let mut index = UserIndex::default();
    assert_eq!(index.users_by_owner(&users), None);
    assert!(!index.follows(&users));
    index.sync(&users);
    assert!(index.follows(&users));
    assert_eq!(
        counts(&index, &users),
        [(origin(3, 1), 1), (origin(4, 1), 1)]
    );
    // Addresses alone do not make the owners known.
    let mut partial = UserIndex::default();
    partial.set(SessionId(1), "", "h");
    partial.set(SessionId(2), "", "h");
    assert_eq!(partial.users_by_owner(&users), None);
    partial.sync(&users);
    assert!(partial.follows(&users));
}
