use std::time::Instant;

use tokio::io::AsyncBufReadExt;
use tokio::net::TcpListener;

use super::*;

#[test]
fn ident_replies_parse_as_ircu2() {
    let p = |s: &str| parse_ident_reply(s);
    assert_eq!(
        p("6193, 23 : USERID : UNIX : stjohns\r"),
        Some("stjohns".into())
    );
    assert_eq!(p("1,2:USERID:UNIX:alice"), Some("alice".into()));
    assert_eq!(
        p("1 , 2 : USERID : UNIX,UTF-8 : bob@host"),
        Some("bob".into())
    );
    assert_eq!(
        p("1 , 2 : USERID : UNIX : carol:extra"),
        Some("carol".into())
    );
    assert_eq!(p("1 , 2 : USERID : UNIX : dave eve"), Some("dave".into()));
    assert_eq!(p("1 , 2 : ERROR : NO-USER"), None);
    assert_eq!(p("1 , 2 : USERID : OTHER : 12345"), None);
    assert_eq!(p("1 , 2 : USERID : UNIX :"), None, "no user id");
    assert_eq!(p("1 , 2 : USERID : UNIX :    "), None, "blank user id");
    assert_eq!(p("1 , 2 :: UNIX : x"), None, "empty field");
    assert_eq!(p("garbage"), None);
    assert_eq!(p(""), None);
}

/// A fake identd on 127.0.0.1: answers the first query with `reply(query)` (or stays silent with `None`).
async fn identd(reply: impl Fn(&str) -> Option<String> + Send + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let (rd, mut wr) = stream.into_split();
        let mut line = String::new();
        tokio::io::BufReader::new(rd)
            .read_line(&mut line)
            .await
            .expect("query");
        match reply(&line) {
            Some(answer) => {
                wr.write_all(answer.as_bytes()).await.expect("reply");
            }
            None => tokio::time::sleep(Duration::from_secs(30)).await,
        }
    });
    port
}

fn lookup(ident_port: u16, timeout_ms: u64) -> SystemLookup {
    SystemLookup::new(&LookupConfig {
        dns: false,
        ident: true,
        timeout_ms,
        ..LookupConfig::IRCU
    })
    .with_ident_port(ident_port)
}

fn addr(s: &str) -> SocketAddr {
    s.parse().expect("socket address")
}

#[tokio::test]
async fn ident_queries_remote_and_local_port_and_reads_the_userid() {
    let port = identd(|query| {
        assert_eq!(
            query, "40001 , 6667\r\n",
            "RFC 1413: <their port> , <our port>"
        );
        Some("40001 , 6667 : USERID : UNIX : alice\r\n".into())
    })
    .await;
    let got = lookup(port, 9_000)
        .ident(addr("127.0.0.1:6667"), addr("127.0.0.1:40001"))
        .await;
    assert_eq!(
        got,
        LookupResult::Ident {
            user: Some("alice".into())
        }
    );
}

#[tokio::test]
async fn ident_error_reply_is_no_response() {
    let port = identd(|_| Some("40001 , 6667 : ERROR : HIDDEN-USER\r\n".into())).await;
    let got = lookup(port, 9_000)
        .ident(addr("127.0.0.1:6667"), addr("127.0.0.1:40001"))
        .await;
    assert_eq!(got, LookupResult::Ident { user: None });
}

#[tokio::test]
async fn ident_refused_connection_is_no_response() {
    // Bind and drop a listener: its port refuses connections.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        l.local_addr().expect("addr").port()
    };
    let got = lookup(port, 9_000)
        .ident(addr("127.0.0.1:6667"), addr("127.0.0.1:40001"))
        .await;
    assert_eq!(got, LookupResult::Ident { user: None });
}

#[tokio::test]
async fn silent_identd_gives_up_within_the_budget() {
    let port = identd(|_| None).await;
    let started = Instant::now();
    let got = lookup(port, 200)
        .ident(addr("127.0.0.1:6667"), addr("127.0.0.1:40001"))
        .await;
    assert_eq!(got, LookupResult::Ident { user: None });
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn ident_from_a_wildcard_local_address_still_asks() {
    let port = identd(|_| Some("1 , 2 : USERID : UNIX : bob\r\n".into())).await;
    let got = lookup(port, 9_000)
        .ident(addr("0.0.0.0:6667"), addr("127.0.0.1:40001"))
        .await;
    assert_eq!(
        got,
        LookupResult::Ident {
            user: Some("bob".into())
        }
    );
}

#[tokio::test]
async fn dns_disabled_answers_no_name_without_a_resolver() {
    let l = SystemLookup::new(&LookupConfig::OFF);
    assert!(l.resolver.is_none());
    assert_eq!(
        l.dns("192.0.2.1".parse().expect("ip")).await,
        LookupResult::Dns {
            hostname: None,
            addrs: Vec::new()
        }
    );
    let none = NoLookup;
    assert_eq!(
        none.ident(addr("127.0.0.1:1"), addr("127.0.0.1:2")).await,
        LookupResult::Ident { user: None }
    );
}
