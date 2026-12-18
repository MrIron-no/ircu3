# Contributing to ircu3

Thank you for helping. This page says how to build and test, which rules a change has to follow, and how to submit it.
For how the code is organised, read [docs/CODEMAP.md](docs/CODEMAP.md). To report a security problem, see
[SECURITY.md](SECURITY.md) instead of opening an issue.

## Build and test

You need Rust 1.95 or newer (`rust-version` in `Cargo.toml`), installed with [rustup](https://rustup.rs). The toolchain, the build
packages and the Docker image alternative are described in [INSTALL.md](INSTALL.md#requirements). You also need [`just`](https://github.com/casey/just) and
[`cargo-nextest`](https://nexte.st). The Docker suites also need Docker; `just preflight` checks the host.

```sh
just fmt              # cargo fmt --all
just lint             # cargo clippy --workspace --all-targets -- -D warnings
just test             # unit, property, simulator and scenario suites
just test-full        # the same, then simulator and scenario suites in release with 1000 seeds (CI)
just test-control     # the runtime and ircd suites with the test-control endpoints
just docker-build     # the server images, then the Docker scenarios: just docker-test-quick
```

CI runs `cargo fmt --all -- --check`, `just lint`, `just test-full` and `just test-control` on Linux x86-64 and
aarch64, so run the first two before you push. On macOS the Linux-only kTLS, descriptor-passing and pidfd tests
are skipped; `just test-linux` runs them in a container. [docs/testing.md](docs/testing.md) explains the test
layers, the seed and environment variables, how to reproduce a failing seed, and how to write a scenario.

Simulator and scenario tests are deterministic: a failure prints its seed, and `SIM_SEEDS=1 SIM_SEED_BASE=<seed>`
reproduces it.

## Design rules

Every change keeps to the [Design rules](docs/CODEMAP.md#design-rules): state is serialisable for handover,
`core`, `node`, `irc` and `p10` are sans-IO and deterministic (no async, clocks, randomness, I/O or hash maps), OS
calls stay in `crates/platform` and `crates/host`, and so on.

## IRCu parity

ircu2 is the behaviour reference. Where IRCu defines an answer, give the same one, and name the ircu2 source you
followed in the module documentation (see the table in [docs/CODEMAP.md](docs/CODEMAP.md)). `just ircu2-diff`
compares a scripted session with a real ircu2.

A feature IRCu does not have is an extra. Extras are opt-in and off by default: switch them with a `[features]` entry
in the signed `network.toml` (for anything that changes replicated state) or a per-server key in `node.toml`. A
deliberate difference from IRCu is documented in [docs/ircu-differences.md](docs/ircu-differences.md) in the same
change.

## Replicated changes need a rules version

Everything the network replicates (event payloads, the state, `apply`) must give the same result on every server.
Once a format or an `apply` rule is released it is frozen, and golden known-answer tests pin it. A change to released
behaviour is therefore a new rules version:

- gate the new behaviour on `state.rules_version` in `core` (see `crates/core/src/rules.rs`), keep the old behaviour for
  lower versions, and append new payload variants rather than reordering;
- the next version stays unreleased (`UNRELEASED_MAX_RULES`) until it ships; releasing raises `SUPPORTED_MAX_RULES`;
  the network activates it once every member advertises it;
- never update a golden fixture to make a test pass. A failing golden test means a released encoding changed.

Wire-level changes (frame layouts) are versioned the same way by the mesh protocol version; see
[Rolling upgrades](docs/operating.md#rolling-upgrades-and-the-mesh-protocol).

## Documentation and comments

Documentation describes current behaviour. Put history in the [CHANGELOG](CHANGELOG.md) and in git, not in the docs
or in code comments: no dates, phase or ticket numbers, or "since the review of ...". Comments explain why, where the
code is not obvious. User-visible changes get an entry under **Unreleased** in the changelog.

## Commits and pull requests

- Commit messages are a short lowercase area, a colon and an imperative summary, for example
  `heal: join another side's attempt only early in its offer's lifetime` or `docs: update the roadmap`. Add a body when
  the reason is not obvious.
- Keep a commit to one change, and include its tests.
- Open a pull request against `main`. Describe what changed and why, and how you tested it.

## How ircu3 is made

The README's ["How ircu3 is made"](README.md#how-ircu3-is-made) note describes how the project is developed. The rules above apply to every change,
whoever or whatever wrote it.

## License

By contributing you agree that your contribution is licensed under GPL-2.0-or-later, as in [LICENSE](LICENSE).
