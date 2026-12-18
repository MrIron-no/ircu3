//! The echo service of the README as a program: `cargo run -p ircu3-service --example echo -- service.toml`.
//!
//! It loads `service.toml` (crates/service/src/config.rs), dials its hubs over TLS with the network config's pins,
//! introduces the pseudo-user `Echo` once the member is ready and answers every private message with a notice.

use std::path::PathBuf;
use std::sync::Arc;

use ircu3_service::tls::TlsConnector;
use ircu3_service::types::{Incarnation, MsgKind, MsgTarget, SessionId, Time};
use ircu3_service::{Event, PseudoUser, Runner, ServiceConfig, ServiceCore};

#[derive(Default)]
struct Echo {
    me: Option<SessionId>,
}

impl Echo {
    fn on_event(&mut self, core: &mut ServiceCore, now: Time, event: Event) {
        match event {
            // A restart is a new incarnation: the old pseudo-users quit with it, so introduce again.
            Event::Ready => {
                let me = core.pseudo_users().into_keys().next();
                self.me = me.or_else(|| {
                    core.introduce(
                        now,
                        PseudoUser::new("Echo", "echo", "services.example.net", "Echo"),
                    )
                    .map_err(|e| eprintln!("introduce: {e}"))
                    .ok()
                });
            }
            Event::Message { message, .. } if message.kind == MsgKind::Privmsg => {
                let Some(me) = self.me else { return };
                let text = format!("echo: {}", message.text);
                if let Err(e) = core.send(
                    now,
                    me,
                    MsgTarget::User(message.from),
                    MsgKind::Notice,
                    &text,
                ) {
                    eprintln!("send: {e}");
                }
            }
            Event::Warning { text } => eprintln!("warning: {text}"),
            _ => {}
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .ok_or("usage: echo <service.toml>")?;
    let cfg = ServiceConfig::load(&path)?;
    let connector = TlsConnector::load(&cfg.node.network, &cfg.cert, &cfg.key)?;
    let clock = ircu3_service::runner::Clock::new();
    let now = clock.now();
    let core = ServiceCore::with_peers(cfg.node, cfg.peers, Incarnation(now.wall_ms), now);
    let mut echo = Echo::default();
    Runner::with_clock(core, Arc::new(connector), clock)
        .run(move |core, now, event| echo.on_event(core, now, event))
        .await;
    Ok(())
}
