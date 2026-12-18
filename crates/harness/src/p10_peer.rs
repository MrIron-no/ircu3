//! A scripted P10 server for the Docker scenarios: it links to a gateway's `p10_listen` as GNUWorld does (`PASS`, then
//! `SERVER <name> 1 <start> <now> J10 <YY>]]] +s6`), reads the gateway's handshake and burst, sends its own burst and
//! keeps every line the gateway sends, answering the gateway's `PING` (`G`) with a `PONG` (`Z`). It knows the P10
//! forms only as far as the scenarios check them ([`server_intro`], [`command`]); the protocol itself is the
//! `ircu3-p10` crate's.

use std::time::Duration;

use anyhow::{Context, bail};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};

/// One P10 server's end of a link to a gateway.
pub struct P10Peer {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    /// Our base64 server numeric (`YY`).
    pub numeric: String,
    /// Every line the gateway sent, in order.
    pub seen: Vec<String>,
    /// Lines read but not yet looked at by [`P10Peer::until`].
    unread: usize,
    closed: bool,
}

/// A `SERVER` (`S`) introduction the gateway sent: its source (the uplink's numeric, `None` for the handshake's
/// `SERVER` line), the server's name, hop count and base64 numeric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIntro {
    pub uplink: Option<String>,
    pub name: String,
    pub hops: u32,
    pub numeric: String,
}

/// The command (token) of a server line: its second word (`AB S …` is `S`), or the first for an unprefixed line.
pub fn command(line: &str) -> Option<&str> {
    let mut words = line.split(' ');
    let first = words.next()?;
    if matches!(first, "PASS" | "SERVER" | "ERROR") {
        return Some(first);
    }
    words.next()
}

/// `line` as a server introduction: `SERVER <name> <hops> <start> <link> J10|P10 <YY><cap> <flags> :<desc>` or
/// `<uplink> S <name> …`.
pub fn server_intro(line: &str) -> Option<ServerIntro> {
    let words: Vec<&str> = line.split(' ').collect();
    let (uplink, rest) = match words.first()? {
        &"SERVER" => (None, &words[1..]),
        src if words.get(1) == Some(&"S") => (Some(src.to_string()), &words[2..]),
        _ => return None,
    };
    let numeric = rest.get(5)?.get(..2)?.to_string();
    Some(ServerIntro {
        uplink,
        name: rest.first()?.to_string(),
        hops: rest.get(1)?.parse().ok()?,
        numeric,
    })
}

impl P10Peer {
    /// Connects to `addr` and introduces itself as `name` with numeric `numeric` (base64 `YY`) and `password`.
    pub async fn connect(
        addr: &str,
        name: &str,
        numeric: &str,
        password: &str,
    ) -> anyhow::Result<P10Peer> {
        let stream = TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to {addr}"))?;
        let (rd, wr) = stream.into_split();
        let mut peer = P10Peer {
            reader: BufReader::new(rd),
            writer: wr,
            numeric: numeric.to_string(),
            seen: Vec::new(),
            unread: 0,
            closed: false,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        peer.send(&format!("PASS :{password}")).await?;
        peer.send(&format!(
            "SERVER {name} 1 {now} {now} J10 {numeric}]]] +s6 :scripted P10 peer"
        ))
        .await?;
        Ok(peer)
    }

    /// Sends one line (without CR LF).
    pub async fn send(&mut self, line: &str) -> anyhow::Result<()> {
        self.writer
            .write_all(format!("{line}\r\n").as_bytes())
            .await
            .context("writing to the P10 link")
    }

    /// Makes every line read so far unread again, for [`P10Peer::until`] and [`P10Peer::burst`].
    pub fn rewind(&mut self) {
        self.unread = 0;
    }

    /// Whether the gateway closed the link.
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Reads until a line not looked at before satisfies `want`, within `timeout`; fails on a close or a timeout.
    /// Every line is kept in [`P10Peer::seen`]; the gateway's `PING`s are answered.
    pub async fn until(
        &mut self,
        what: &str,
        timeout: Duration,
        want: impl Fn(&str) -> bool,
    ) -> anyhow::Result<String> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            while self.unread < self.seen.len() {
                let line = self.seen[self.unread].clone();
                self.unread += 1;
                if want(&line) {
                    return Ok(line);
                }
            }
            if self.closed {
                bail!("the gateway closed the P10 link waiting for {what}");
            }
            match tokio::time::timeout_at(deadline, self.read_line()).await {
                Ok(r) => r?,
                Err(_) => bail!("timed out waiting for {what}"),
            }
        }
    }

    /// Reads whatever arrives within `window` (for counting what was sent after an event).
    pub async fn drain(&mut self, window: Duration) -> anyhow::Result<Vec<String>> {
        let start = self.seen.len();
        let deadline = tokio::time::Instant::now() + window;
        while !self.closed {
            match tokio::time::timeout_at(deadline, self.read_line()).await {
                Ok(r) => r?,
                Err(_) => break,
            }
        }
        self.unread = self.seen.len();
        Ok(self.seen[start..].to_vec())
    }

    async fn read_line(&mut self) -> anyhow::Result<()> {
        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .await
            .context("reading the P10 link")?;
        if n == 0 {
            self.closed = true;
            return Ok(());
        }
        let line = line.trim_end().to_string();
        // ircu2's `ms_ping`: `<YY> Z <YY> :<origin>` back to the pinging server.
        if command(&line) == Some("G")
            && let Some(origin) = line.split(' ').next()
        {
            let me = self.numeric.clone();
            self.send(&format!("{me} Z {me} :{origin}")).await?;
        }
        self.seen.push(line);
        Ok(())
    }

    /// The gateway's handshake and burst, up to its `EB`; then sends `ours` (the peer's burst lines) and its own `EB`,
    /// and waits for the gateway's `EA`. Returns the gateway's lines up to its `EB`.
    pub async fn burst(
        &mut self,
        ours: &[String],
        timeout: Duration,
    ) -> anyhow::Result<Vec<String>> {
        let start = self.unread;
        self.until("the gateway's SERVER", timeout, |l| {
            command(l) == Some("SERVER")
        })
        .await?;
        self.until("the gateway's EB", timeout, |l| command(l) == Some("EB"))
            .await?;
        let theirs = self.seen[start..].to_vec();
        for line in ours {
            self.send(line).await?;
        }
        let eb = format!("{} EB", self.numeric);
        self.send(&eb).await?;
        self.until("the gateway's EA", timeout, |l| command(l) == Some("EA"))
            .await?;
        Ok(theirs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_intros_and_commands_parse() {
        assert_eq!(
            server_intro("SERVER mesh.testnet 1 1700000000 1700000001 J10 AB]]] +h6 :ircu3 mesh"),
            Some(ServerIntro {
                uplink: None,
                name: "mesh.testnet".into(),
                hops: 1,
                numeric: "AB".into(),
            })
        );
        assert_eq!(
            server_intro("AB S hub1.testnet 2 0 1700000001 J10 AC]]] +6 :ircu3 mesh"),
            Some(ServerIntro {
                uplink: Some("AB".into()),
                name: "hub1.testnet".into(),
                hops: 2,
                numeric: "AC".into(),
            })
        );
        assert_eq!(server_intro("AB N alice 1 0 a h +i AAAAAA ACAAA :a"), None);
        assert_eq!(command("AB EB"), Some("EB"));
        assert_eq!(command("SERVER x 1"), Some("SERVER"));
        assert_eq!(command("ERROR :Closing Link"), Some("ERROR"));
    }

    /// The peer against a scripted gateway on a local socket: handshake, burst both ways, a PING answered.
    #[tokio::test]
    async fn the_peer_bursts_and_answers_pings() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let gateway = tokio::spawn(async move {
            let (s, _) = listener.accept().await.expect("accept");
            let (rd, mut wr) = s.into_split();
            let mut rd = BufReader::new(rd);
            let mut got = Vec::new();
            for _ in 0..2 {
                let mut l = String::new();
                rd.read_line(&mut l).await.expect("read");
                got.push(l.trim_end().to_string());
            }
            wr.write_all(
                b"PASS :pw\r\nSERVER mesh.testnet 1 1 2 J10 AB]]] +h6 :m\r\nAB S hub1.testnet 2 0 2 J10 AC]]] +6 :m\r\nAB EB\r\n",
            )
            .await
            .expect("write");
            loop {
                let mut l = String::new();
                if rd.read_line(&mut l).await.expect("read") == 0 {
                    break;
                }
                let l = l.trim_end().to_string();
                if l == "Az EB" {
                    wr.write_all(b"AB EA\r\nAB G !1 Az :1\r\n")
                        .await
                        .expect("write");
                }
                got.push(l.clone());
                if l.starts_with("Az Z") {
                    break;
                }
            }
            got
        });
        let mut peer = P10Peer::connect(&addr, "services.testnet", "Az", "pw")
            .await
            .expect("connect");
        let theirs = peer
            .burst(
                &["Az N X 1 1 x h +i AAAAAA AzAAA :X".to_string()],
                Duration::from_secs(5),
            )
            .await
            .expect("burst");
        assert!(theirs.iter().any(|l| l.starts_with("AB S hub1.testnet")));
        peer.until("the ping", Duration::from_secs(5), |l| {
            command(l) == Some("G")
        })
        .await
        .expect("ping");
        let got = gateway.await.expect("gateway");
        assert_eq!(got[0], "PASS :pw");
        assert!(
            got[1].starts_with("SERVER services.testnet 1 ")
                && got[1].ends_with("J10 Az]]] +s6 :scripted P10 peer")
        );
        assert!(got.contains(&"Az N X 1 1 x h +i AAAAAA AzAAA :X".to_string()));
        assert_eq!(got.last().map(String::as_str), Some("Az Z Az :AB"));
    }
}
