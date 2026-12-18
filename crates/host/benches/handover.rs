//! The handover freeze budget (`docs/design/hot-reload.md`): encode, decode and restore of a large
//! `HandoverState`, with the blob's size and what it is made of.
//!
//! `just bench-handover` (release). `HANDOVER_LOAD=mid` builds the regression test's smaller state instead of the
//! target (10k clients, four 2k-member channels, a 100k-event log); `HANDOVER_ITERS` sets the repetitions (5).
//!
//! The handover modules are compiled into this benchmark from their source files, private items included.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

/// The modules of `src/handover` the benchmark needs.
#[allow(dead_code)]
#[path = "../src/handover"]
mod handover {
    pub mod codec;
    pub mod load;
    pub mod state;
}

/// WebSocket framing state, which client records carry.
#[allow(dead_code)]
#[path = "../src/ws.rs"]
mod ws;

use std::time::{Duration, Instant};

use ircu3_irc::handover as payload;
use ircu3_irc::server::Server;

use crate::handover::load::LoadSpec;
use crate::handover::{codec, load};

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn mib(bytes: usize) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

/// Minimum and median of `samples`.
fn summary(samples: &mut [Duration]) -> String {
    samples.sort();
    format!(
        "min {:8.2} ms  median {:8.2} ms",
        ms(samples[0]),
        ms(samples[samples.len() / 2])
    )
}

fn main() {
    // `cargo bench` passes `--bench`; nothing else is taken from the command line.
    let (name, spec) = match std::env::var("HANDOVER_LOAD").as_deref() {
        Ok("mid") => ("mid", LoadSpec::MID),
        _ => ("target", LoadSpec::TARGET),
    };
    let iters: usize = std::env::var("HANDOVER_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5)
        .max(1);

    let started = Instant::now();
    let state = load::build(&spec);
    let built = started.elapsed();
    let f = state.server.node().footprint();
    println!("handover bench: {name} load {spec:?}");
    println!(
        "  built in {:.1} s: {} clients, {} users, {} channels, log {} live + {} archived events",
        built.as_secs_f64(),
        state.clients.len(),
        state.server.state().users.len(),
        state.server.state().channels.len(),
        f.log_len,
        f.archive_len,
    );

    let blob = codec::encode(&state).expect("encode");
    let node = payload::encode(state.server.node())
        .expect("encode node")
        .len();
    let server = payload::encode(&state.server).expect("encode server").len();
    let records = payload::encode(&state.clients)
        .expect("encode records")
        .len();
    println!(
        "  blob {:.2} MiB ({} bytes): node {:.2} MiB, rest of the server (clients, views) {:.2} MiB, records {:.2} MiB",
        mib(blob.len()),
        blob.len(),
        mib(node),
        mib(server - node),
        mib(records),
    );
    // Where the time goes: the node alone and the whole server (its clients are the difference), best of three.
    let part = |what: &str, enc: &dyn Fn() -> Vec<u8>, dec: &dyn Fn(&[u8])| {
        let (mut e, mut d) = (Duration::MAX, Duration::MAX);
        for _ in 0..3 {
            let t0 = Instant::now();
            let bytes = enc();
            let t1 = Instant::now();
            dec(&bytes);
            e = e.min(t1 - t0);
            d = d.min(t1.elapsed());
        }
        println!(
            "  {what:<15} encode {:8.2} ms  decode {:8.2} ms",
            ms(e),
            ms(d)
        );
    };
    part(
        "node",
        &|| payload::encode(state.server.node()).expect("encode"),
        &|b| drop(payload::decode::<ircu3_node::node::Node>(b).expect("decode")),
    );
    part(
        "server",
        &|| payload::encode(&state.server).expect("encode"),
        &|b| drop(payload::decode::<Server>(b).expect("decode")),
    );

    let mut encode = Vec::new();
    let mut decode = Vec::new();
    let mut restore = Vec::new();
    let mut total = Vec::new();
    for _ in 0..iters {
        let t0 = Instant::now();
        let blob = codec::encode(&state).expect("encode");
        let t1 = Instant::now();
        let back = codec::decode(&blob).expect("decode");
        let t2 = Instant::now();
        let node_cfg = back.server.node().config().clone();
        let cfg = back.server.config().clone();
        let restored = Server::restore(back.server, node_cfg, cfg).expect("restore");
        let t3 = Instant::now();
        std::hint::black_box(&restored);
        encode.push(t1 - t0);
        decode.push(t2 - t1);
        restore.push(t3 - t2);
        total.push(t3 - t0);
        drop(restored);
    }
    let mut both: Vec<Duration> = encode.iter().zip(&decode).map(|(e, d)| *e + *d).collect();
    println!("  encode          {}", summary(&mut encode));
    println!("  decode          {}", summary(&mut decode));
    println!("  encode+decode   {}", summary(&mut both));
    println!("  restore         {}", summary(&mut restore));
    println!("  total           {}", summary(&mut total));
}
