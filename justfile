# Build the release binaries into target/release: ircd always; --with-gateway adds ircu3-gateway (the P10 gateway),
# --with-admin adds ircu3-admin (the network admin web UI), --all both. `just install` installs what was built.
build *flags:
    #!/usr/bin/env bash
    set -euo pipefail
    bins=(ircd)
    for f in {{flags}}; do
        case "$f" in
            --with-gateway) bins+=(ircu3-gateway);;
            --with-admin) bins+=(ircu3-admin);;
            --all) bins+=(ircu3-gateway ircu3-admin);;
            *) echo "just build: unknown flag $f (--with-gateway, --with-admin, --all)" >&2; exit 2;;
        esac
    done
    pkgs=(); for b in $(printf '%s\n' "${bins[@]}" | sort -u); do pkgs+=(-p "$b"); done
    cargo build --release --locked "${pkgs[@]}"
    # What this build produced, for `just install`.
    printf '%s\n' "${bins[@]}" | sort -u > target/release/ircu3-built

# Install the release binaries into PREFIX/bin (default /usr/local) and, on Linux, the ircu3 user, /etc/ircu3,
# /var/lib/ircu3, /var/log/ircu3, /run/ircu3 and the systemd units (INSTALL.md). Uses sudo; never overwrites your
# configs or edited units. Options: --prefix DIR, --no-system (binaries only).
install *args:
    contrib/scripts/install {{args}}

# Sign ./network.toml with ./admin.key and post it to a member (contrib/scripts/netconfig-deploy --help):
# just netconfig-deploy [--ssh hub1.example.net] [--token-file token] [--fetch]
netconfig-deploy *args:
    contrib/scripts/netconfig-deploy {{args}}

# Format all crates.
fmt:
    cargo fmt --all

# Lint the whole workspace; warnings are errors.
lint:
    cargo clippy --workspace --all-targets -- -D warnings

# Run unit, property and simulator suites (per-scenario default seed counts; fast dev loop).
test:
    cargo nextest run --workspace

# CI: the workspace suites without the simulator and scenario crates, then those crates in release with 1,000 seeds
# per test (release keeps the long seed runs inside the per-test timeout), then the lag suites in release at their
# default seeds. `just lag-full` runs the lag suites with more seeds.
test-full:
    cargo nextest run --workspace -E 'not (package(ircu3-sim) | package(ircu3-scenarios))'
    SIM_SEEDS=1000 cargo nextest run --release -p ircu3-sim -p ircu3-scenarios -E 'not binary(/lag$/)'
    cargo nextest run --release -p ircu3-sim -E 'binary(/lag$/)'

# The lag suites (minutes of simulated lag and loss) with more seeds, in release. Slow; not part of CI. Run before a
# release or after changing link timers, splits or heals.
lag-full seeds="50":
    SIM_SEEDS={{seeds}} cargo nextest run --release -p ircu3-sim -E 'binary(/lag$/)'

# Run the server runtime and ircd suites with the test-control endpoints (admin /inject, /clock, /audit).
test-control:
    cargo nextest run -p ircu3-host -p ircd --features ircu3-host/test-control,ircd/test-control

# The hot-reload freeze budget (release): the handover benchmark at the target load (10k clients, four 2k-member
# channels, a 100k-event log; HANDOVER_LOAD=mid for the 2k-client load), then the timing test (encode + decode
# under 60 ms).
bench-handover:
    cargo bench -p ircu3-host --bench handover
    cargo test --release -p ircu3-host -- --ignored target_load_meets_the_freeze_budget

# The view flush cost per state change (release): the cost table, then the gate (1000 local
# clients in a 2000-member channel: an isolated user's AWAY under 5 ms, a member's AWAY, a JOIN and a PART under
# 25 ms).
bench-views:
    cargo test --release -p ircu3-irc --test view_flush_perf -- --ignored --nocapture --test-threads 1

# G-line costs at 40k users and 80k G-lines (release): registration check, JOIN (BADCHAN), merge, bulk GlineSet and a
# log rewind replaying registrations. Sizes via GLINE_PERF_USERS, GLINE_PERF_GLINES and friends (see the file).
bench-glines:
    cargo test --release -p ircu3-core --test gline_perf -- --ignored --nocapture --test-threads 1

# Run the workspace tests on Linux in a rust:1-trixie container (kTLS, descriptor passing, pidfd), plus the ircd
# test-control suite. Needs the kernel `tls` module on the Docker host (colima: `colima ssh -- sudo modprobe tls`).
# kTLS tests fail instead of skipping (IRCU3_REQUIRE_KTLS=1 unless set otherwise); the rekey tests need Linux
# >= 6.14 and skip below it unless IRCU3_REQUIRE_KTLS_REKEY=1. Cargo registry, toolchain, target dir and
# cargo-nextest live in named volumes (ircu3-linux-*). Extra arguments go to nextest.
test-linux *args:
    docker run --rm -v "$PWD":/src -w /src \
        -v ircu3-linux-cargo:/usr/local/cargo/registry -v ircu3-linux-rustup:/usr/local/rustup \
        -v ircu3-linux-target:/target -v ircu3-linux-tools:/opt/tools -e CARGO_TARGET_DIR=/target \
        -e IRCU3_REQUIRE_KTLS="${IRCU3_REQUIRE_KTLS:-1}" -e IRCU3_REQUIRE_KTLS_REKEY="${IRCU3_REQUIRE_KTLS_REKEY:-0}" \
        -e SIM_SEEDS rust:1-trixie bash -c '\
        set -euo pipefail; \
        echo "uname -r: $(uname -r)"; \
        if [ ! -x /opt/tools/cargo-nextest ]; then \
            arch=$(uname -m); case "$arch" in aarch64) asset=linux-arm;; *) asset=linux;; esac; \
            curl -LsSf "https://get.nexte.st/latest/$asset" | tar zxf - -C /opt/tools; \
        fi; \
        cargo run -q -p ircu3-platform --example caps; \
        /opt/tools/cargo-nextest nextest run --workspace "$@"; \
        /opt/tools/cargo-nextest nextest run -p ircu3-host -p ircd --features ircu3-host/test-control,ircd/test-control "$@"' test-linux {{args}}

# Nightly simulator run with many seeds from a time-based seed base.
sim-nightly:
    SIM_SEEDS=10000 SIM_SEED_BASE=$(date +%s) cargo nextest run --profile nightly --release -p ircu3-sim -p ircu3-scenarios -E 'not binary(/lag$/)'
    SIM_SEEDS=200 SIM_SEED_BASE=$(date +%s) cargo nextest run --profile nightly --release -p ircu3-sim -E 'binary(/lag$/)'

# Build the server Docker images (ircd and ircu3-gateway): ircu3:test (test-control endpoints) and ircu3:release (the
# release-build probe in docker_adversarial; rebuilt here so it never goes stale).
docker-build:
    docker build -f docker/Dockerfile --build-arg CARGO_FEATURES=test-control --build-arg IRCU3_VERSION="$(docker/version-id.sh)" -t ircu3:test .
    docker build -f docker/Dockerfile --build-arg IRCU3_VERSION="$(docker/version-id.sh)" -t ircu3:release .

# Run scenarios against Docker containers, quick topology. The harness talks to the daemon of DOCKER_HOST, else of
# DOCKER_CONTEXT (e.g. DOCKER_CONTEXT=colima-rekey, as the docker CLI does), else the default socket. The upgrade
# scenarios (tests/upgrade.rs) run 10 upgrades here (IRCU3_UPGRADES overrides) and skip with a SKIP line when the
# Docker host has no kTLS or the image no ircd-next.
docker-test-quick:
    IRCU3_DOCKER=1 IRCU3_TOPOLOGY=quick cargo nextest run -p ircu3-scenarios --test-threads 1

# Run scenarios against Docker containers, full topology (upgrade_under_load: 100 upgrades, still on the quick
# topology).
docker-test-full:
    IRCU3_DOCKER=1 IRCU3_TOPOLOGY=full cargo nextest run -p ircu3-scenarios --test-threads 1

# Build the cservice-api image (IRCU3_CSAPI_IMAGE, default ircu3-csapi:test) from a cservice-api checkout
# (CSERVICE_API_SRC, default ../cservice-api) for `just csapi-test`.
csapi-build:
    docker build -f contrib/cservice-api/Dockerfile -t "${IRCU3_CSAPI_IMAGE:-ircu3-csapi:test}" "${CSERVICE_API_SRC:-../cservice-api}"

# The real cservice-api as the SASL policy service instead of policyd (opt-in; needs `just docker-build` and
# `just csapi-build`): every cluster runs Postgres, Redis and cservice-api, and the cservice_api suite checks PLAIN,
# TOTP, EXTERNAL, suspended and CERTONLY accounts, the operator grant, failing closed and cservice-api following the
# signed network config for its member pins (IRCU3_CSAPI_PINS=static: static pins instead). Extra arguments go to
# nextest. Any other scenario runs against cservice-api too with IRCU3_POLICY=cservice-api (static pins).
csapi-test *args:
    IRCU3_DOCKER=1 IRCU3_POLICY=cservice-api cargo nextest run -p ircu3-scenarios --test cservice_api --test-threads 1 {{args}}

# Start a test network in Docker for a real IRC client (quick or full; needs `just docker-build`).
# Prints each node's TLS/plaintext client address and the test SASL accounts; Ctrl-C tears down.
# IRCU3_SERVICE=<name> adds a service member for a service process run outside Docker (IRCU3_SERVICE_SCOPES,
# IRCU3_SERVICE_NICKS): its files and the hubs' mesh addresses go to tests-output/irc-up/ (docs/testing.md).
# IRCU3_GATEWAY=<n> adds n P10 gateway members (gw1 carries the link) and writes tests-output/irc-up/gateway/ for
# contrib/gnuworld-link; IRCU3_SASL=p10 relays SASL to the P10 services (docs/gateway.md).
irc-up topology="quick":
    cargo run -p ircu3-harness --bin irc_up -- {{topology}}

# Faults in the running `just irc-up` network, through its fault control (admin UI port IRCU3_UI_PORT, default
# 8090). `partition` takes two or more groups of comma-separated names (name the service member in a group to keep
# it on that side): just irc-fault partition hub1,x.testnet hub2,hub3,leaf1,leaf2. `heal` removes every partition;
# `delay <node> <ms>` delays a node's egress (0 removes it).
irc-fault action *args:
    #!/usr/bin/env bash
    set -euo pipefail
    url="http://127.0.0.1:${IRCU3_UI_PORT:-8090}/_fault/{{action}}"
    set -- {{args}}
    case "{{action}}" in
        partition)
            [ "$#" -ge 2 ] || { echo "usage: just irc-fault partition <a,b,...> <c,d,...> [...]" >&2; exit 2; }
            groups=""
            for g in "$@"; do
                items=""
                IFS=',' read -ra names <<< "$g"
                for n in "${names[@]}"; do [ -n "$n" ] && items+="\"$n\","; done
                groups+="[${items%,}],"
            done
            body="{\"groups\":[${groups%,}]}";;
        heal)
            [ "$#" -eq 0 ] || { echo "usage: just irc-fault heal" >&2; exit 2; }
            body="";;
        delay)
            [ "$#" -eq 2 ] || { echo "usage: just irc-fault delay <node> <ms>" >&2; exit 2; }
            body="{\"node\":\"$1\",\"ms\":$2}";;
        *) echo "unknown fault {{action}}: expected partition, heal or delay" >&2; exit 2;;
    esac
    if [ -n "$body" ]; then
        curl -sS --fail-with-body -X POST -H 'content-type: application/json' --data "$body" "$url"
    else
        curl -sS --fail-with-body -X POST "$url"
    fi

# Hydra demo (docs/design/hydra.md; needs `just docker-build` and python3): 3 hubs + 3 leaves at rules v5, the
# Python client (contrib/hydra-client) primary on leaf1 with its standby where the network's HYDRA SERVERS advice
# says (servers="advice", the default: the client is given leaf1 only), or on leaf2 (servers="explicit": the
# operator override), an observer on leaf3. After ~10 s leaf1 is cut off (split), killed (kill) or handed off
# (handoff), or the client drops every connection and resumes on its standby's server (resume,
# docs/design/resume.md), then healed; prints a summary and fails if the observer saw a QUIT/JOIN of the Hydra user
# or the client stopped chatting. Fixed ports from IRCU3_PORT_BASE (default here 26667: a restarted leaf keeps its
# address, and the signed config's client addresses are the published ports); admin UI on IRCU3_UI_PORT (8090).
hydra-demo mode="split" servers="advice":
    IRCU3_PORT_BASE="${IRCU3_PORT_BASE:-26667}" cargo run -p ircu3-harness --bin hydra_demo -- {{mode}} {{servers}}

# Show a node's server-to-server trace in the `just irc-up` network. Default: start the idle
# `tap` member that IRCU3_TAP=<hub> configures and show its whole join, then live (Ctrl-C stops
# it). Other nodes are switched to tracing and back on Ctrl-C. Extra options: --json,
# --filter <kind>|lifecycle, --all (beacons too), --full, --reconnect[=<peer>] (not the tap).
s2s-tap node="tap" *options:
    cargo run -q -p ircu3-harness --bin s2s_tap -- {{node}} {{options}}

# Check that the host can run the Docker suites.
preflight:
    cargo run -p ircu3-harness --bin preflight

# Build and run the kTLS handover spike.
spike:
    docker build -f spikes/ktls-handover/Dockerfile -t ircu3-spike spikes/ktls-handover && docker run --rm --cap-add NET_ADMIN ircu3-spike


# Controls first: the sim partition suite and the Docker quick suite must pass on the unmutated
# core (`ircu3:test`). Then both must fail against a core built with `mutation-arrival-order`.
# A mutant run counts as detection only if it is a test failure (nextest exit code 100) whose
# output shows a divergence (state_hash differs, not converged, oracle found, SCENARIO FAILURE).
# Output goes to tests-output/mutation-check/.
#
# Prove the harness detects an arrival-order apply bug.
mutation-check:
    #!/usr/bin/env bash
    set -uo pipefail
    seeds=200
    signature='state_hash differs|not converged|oracle found|SCENARIO FAILURE'
    logs=tests-output/mutation-check
    mkdir -p "$logs"
    fail() { echo "MUTATION CHECK FAIL: $*"; exit 1; }
    # Runs a mutant suite (rest of the args), logging to $logs/<backend>.log; fails unless it is
    # a test failure with a divergence signature.
    mutant_run() {
        local backend=$1 log="$logs/$1.log" code
        shift
        "$@" 2>&1 | tee "$log"
        code=${PIPESTATUS[0]}
        [ "$code" -ne 0 ] || fail "mutant survived $backend (every test passed)"
        [ "$code" -eq 100 ] \
            || fail "mutant failed for an unrelated reason $backend (exit code $code, expected test failure 100; see $log)"
        grep -Eq "$signature" "$log" \
            || fail "mutant failed for an unrelated reason $backend (no divergence in output; see $log)"
    }
    mutant=(--features ircu3-core/mutation-arrival-order)

    echo "== control (sim): partitions on the unmutated core, SIM_SEEDS=$seeds (must pass)"
    SIM_SEEDS=$seeds cargo nextest run -p ircu3-scenarios --test partitions \
        || fail "control run failed sim"
    echo "== control (docker): building ircu3:test"
    just docker-build || fail "control run failed docker (build failed)"
    echo "== control (docker): docker-test-quick on ircu3:test (must pass)"
    IRCU3_IMAGE=ircu3:test SIM_SEEDS=0 just docker-test-quick || fail "control run failed docker"

    echo "== mutation check (sim): building the mutant scenarios"
    cargo nextest run -p ircu3-scenarios "${mutant[@]}" --test partitions --no-run \
        || fail "build failed sim"
    echo "== mutation check (sim): partitions, SIM_SEEDS=$seeds (must fail)"
    mutant_run sim env SIM_SEEDS=$seeds \
        cargo nextest run -p ircu3-scenarios "${mutant[@]}" --test partitions
    echo "== mutation check (docker): building ircu3:mutant"
    docker build -f docker/Dockerfile --build-arg CARGO_FEATURES=test-control \
        --build-arg CORE_FEATURES=mutation-arrival-order --build-arg IRCU3_VERSION="$(docker/version-id.sh)" \
        -t ircu3:mutant . \
        || fail "build failed docker (ircu3:mutant image)"
    cargo nextest run -p ircu3-scenarios --no-run || fail "build failed docker (scenario tests)"
    echo "== mutation check (docker): docker-test-quick on ircu3:mutant (must fail)"
    mutant_run docker env IRCU3_IMAGE=ircu3:mutant SIM_SEEDS=0 just docker-test-quick
    echo "MUTATION CHECK PASS: harness detected the arrival-order bug"

# Everything CI runs.
ci:
    just lint test-full test-control

# ircu2 cross-check (harness bin `ircu2_diff`): builds ircu2 from IRCU2_DIR (default ../ircu2) as the
# Docker image IRCU2_IMAGE (default ircu2:diff), starts it with contrib/ircu2-diff/ircd.conf, starts one ircu3 node
# natively (rules v6, loopback ports 36667/36697/37000/38080), runs the same scripted client session against both and
# writes the normalized transcripts and their `diff -u` to tests-output/ircu2-diff/. The Docker daemon is that of
# DOCKER_HOST or DOCKER_CONTEXT, as for the docker CLI.
ircu2-diff:
    #!/usr/bin/env bash
    set -euo pipefail
    ircu2_dir="${IRCU2_DIR:-../ircu2}"
    image="${IRCU2_IMAGE:-ircu2:diff}"
    out=tests-output/ircu2-diff
    container="ircu2-diff-$$"
    node="$PWD/$out/ircu3-node"
    target="${CARGO_TARGET_DIR:-target}"
    mkdir -p "$out"
    docker build --target runtime-tree -t "$image" "$ircu2_dir"
    cargo build -p ircd --features test-control
    cargo build -p ircu3-harness --bin ircu2_diff
    rm -rf "$node"
    "$target/debug/ircu2_diff" render "$node"
    cleanup() {
        docker rm -f "$container" >/dev/null 2>&1 || true
        if [ -n "${ircd_pid:-}" ]; then kill "$ircd_pid" 2>/dev/null || true; fi
    }
    trap cleanup EXIT
    docker create --name "$container" -p 127.0.0.1:26667:6667 "$image" >/dev/null
    docker cp contrib/ircu2-diff/ircd.conf "$container:/opt/ircu/lib/ircd.conf"
    docker start "$container" >/dev/null
    "$target/debug/ircd" --config "$node/node.toml" >"$out/ircu3.log" 2>&1 &
    ircd_pid=$!
    sleep 3
    "$target/debug/ircu2_diff" run 127.0.0.1:26667 127.0.0.1:36667 "$out"
    diff -u "$out/ircu2.txt" "$out/ircu3.txt" >"$out/diff.txt" || true
    echo "$(grep -c '^[-+][^-+]' "$out/diff.txt" || true) differing lines: $out/diff.txt"

# Gateway conformance against a real ircu2 (docs/testing.md "P10 gateway against ircu2"; needs `just docker-build`):
# builds ircu2 from IRCU2_DIR (default ../ircu2) as IRCU3_IRCU2_IMAGE (default ircu2:conf), links it to the gateway
# topology's gw1 and checks every relayed event and the visible state on both sides, once with `[p10]
# network_features` and ircu2's NETWORK_FEATURES off and once with both on. Reports go to tests-output/gateway-ircu2/.
gateway-ircu2 *args:
    #!/usr/bin/env bash
    set -euo pipefail
    image="${IRCU3_IRCU2_IMAGE:-ircu2:conf}"
    docker build --target runtime-tree -t "$image" "${IRCU2_DIR:-../ircu2}"
    IRCU3_DOCKER=1 IRCU3_IRCU2_IMAGE="$image" cargo nextest run -p ircu3-scenarios --test gateway_ircu2 \
        --test-threads 1 --no-fail-fast {{args}}

# Edge-case campaign on the simulator (docs/testing.md "Edge-case campaign"): the history of a long-lived network (every node
# hot reloaded, an idle member, an external member added by signed config, pruned logs) crossed with faults, plus a
# randomised case. KNOWN-FAILING cases fail until the bugs they reproduce are fixed. Metrics go to
# tests-output/campaign.out. `just campaign-sim` = 20 seeds per case; `just campaign-sim 2000` for the random sweep.
campaign-sim seeds="20" *args:
    mkdir -p tests-output
    IRCU3_CAMPAIGN=1 IRCU3_CAMPAIGN_OUT=tests-output/campaign.out SIM_SEEDS={{seeds}} \
        cargo nextest run -p ircu3-scenarios --test campaign --no-fail-fast {{args}}

# The same campaign on real containers (needs `just docker-build`; set IRCU3_IMAGE for a private tag, DOCKER_CONTEXT for
# colima). One run per case, then SIM_SEEDS sim seeds (1: just the smoke seed). Fixed ports from IRCU3_PORT_BASE are
# needed for the Python client cases (a restarted leaf keeps its address).
campaign-docker *args:
    mkdir -p tests-output
    IRCU3_DOCKER=1 IRCU3_CAMPAIGN=1 IRCU3_CAMPAIGN_OUT=tests-output/campaign-docker.out SIM_SEEDS=1 \
        IRCU3_PORT_BASE="${IRCU3_PORT_BASE:-30100}" \
        cargo nextest run -p ircu3-scenarios --test campaign --no-fail-fast --test-threads 1 {{args}}
