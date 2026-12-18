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
