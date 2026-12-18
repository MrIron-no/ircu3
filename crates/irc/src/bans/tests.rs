use super::*;
use crate::config::ClientBlock;

/// `gline_checkmask` (`gline.c` 351-423), worked by hand from the C.
#[test]
fn checkmask_follows_gline_c() {
    let table: &[(&str, MaskCheck)] = &[
        ("host.example.com", MaskCheck::Approved),
        ("*.example.com", MaskCheck::Overridable),
        ("*.com", MaskCheck::Rejected),
        ("*", MaskCheck::Rejected),
        ("example.*", MaskCheck::Rejected),
        ("192.0.2.1", MaskCheck::Approved),
        ("192.0.2.*", MaskCheck::Overridable),
        ("192.0.*", MaskCheck::Overridable),
        ("192.*", MaskCheck::Rejected),
        ("192.0.2.0/24", MaskCheck::Overridable),
        ("192.0.0.0/16", MaskCheck::Overridable),
        ("192.0.0.0/8", MaskCheck::Rejected),
        ("192.0.2.1/32", MaskCheck::Approved),
        ("192.0.2.0/33", MaskCheck::Rejected),
        ("192.0/16", MaskCheck::Rejected),
        ("2001:db8::/32", MaskCheck::Overridable),
        ("2001:db8::/129", MaskCheck::Rejected),
        ("192.0.2.0/24x", MaskCheck::Rejected),
        ("*.0.2.0/24", MaskCheck::Rejected),
    ];
    for (mask, want) in table {
        assert_eq!(gline_checkmask(mask), *want, "{mask}");
    }
}

#[test]
fn canon_userhost_splits_as_ircu() {
    assert_eq!(canon_userhost("u@h"), ("u", Some("h")));
    assert_eq!(canon_userhost("h"), ("*", Some("h")));
    assert_eq!(canon_userhost("$Rbot*"), ("$Rbot*", None));
}

fn client(user: Option<&str>, host: Option<&str>, ip: Option<&str>, port: u16) -> ClientBlock {
    ClientBlock {
        class: None,
        username: user.map(str::to_owned),
        host: host.map(str::to_owned),
        ip: ip.map(str::to_owned),
        password_hash: None,
        maxlinks: 2,
        port,
    }
}

/// `attach_iline` (`s_conf.c` 489-516): the first block whose port and masks all match.
#[test]
fn client_blocks_attach_the_first_match() {
    let blocks = vec![
        client(None, None, Some("10.0.0.0/8"), 0),
        client(Some(""), Some("*.example.net"), None, 6697),
        client(None, Some("*"), None, 0),
    ];
    let find = |ident: &str, host: &str, ip: &str, port: u16| {
        find_client_block(&blocks, port, ident, host, ip)
            .map(|b| blocks.iter().position(|x| std::ptr::eq(x, b)).unwrap_or(99))
    };
    assert_eq!(find("joe", "x.example.net", "10.1.2.3", 6667), Some(0));
    assert_eq!(find("~joe", "x.example.net", "192.0.2.1", 6697), Some(1));
    // A verified ident does not match the empty username mask.
    assert_eq!(find("joe", "x.example.net", "192.0.2.1", 6697), Some(2));
    assert_eq!(find("~joe", "x.example.net", "192.0.2.1", 6667), Some(2));
    assert!(find_client_block(&blocks[..2], 6667, "~joe", "y", "192.0.2.1").is_none());
}

/// `gline_modify` 911-961: the changes text, with IRCu's `;` and ` and`.
#[test]
fn modify_changes_follow_gline_modify() {
    use text::modify_changes;
    assert_eq!(
        modify_changes(Some(" globally activating G-line"), None, None, None),
        " globally activating G-line"
    );
    assert_eq!(
        modify_changes(Some(" globally activating G-line"), Some(5), None, None),
        " globally activating G-line; and changing expiration time to 5"
    );
    assert_eq!(
        modify_changes(None, Some(5), Some(9), Some("why")),
        " changing expiration time to 5; extending record lifetime to 9; and changing reason to \"why\""
    );
    assert_eq!(
        modify_changes(None, None, None, Some("why")),
        " changing reason to \"why\""
    );
}

#[test]
fn passwords_are_redacted() {
    assert_eq!(format!("{:?}", Password("hunter2".into())), "<redacted>");
}
