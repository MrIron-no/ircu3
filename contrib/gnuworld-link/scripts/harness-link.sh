#!/bin/bash
# Links a GNUWorld to the gateway of a `just irc-up` network (IRCU3_GATEWAY=1), next to any other GNUWorld of this
# directory: its own compose project, containers, volume, network and log directory, named after the run.
#
#   scripts/harness-link.sh up   <env file>   # start Postgres and GNUWorld; GNUWorld dials the gateway
#   scripts/harness-link.sh down <env file>   # remove them (before stopping irc-up: they sit on its network)
#   scripts/harness-link.sh logs <env file>   # follow GNUWorld's console
#
# <env file> is the gnuworld.env irc-up writes (tests-output/irc-up/gateway/gnuworld.env): the run's Docker network,
# the gateway's alias and p10_listen port, the link password and the P10 server name the gateway accepts. Nothing is
# built: GNUWorld's image is GW_IMAGE (default ircu3-gw/gnuworld:latest, `docker compose build` of this directory),
# and must be built with GNUWORLD_NEW_IRCU_FEATURES equal to the env file's (the gateway's [p10] network_features).
# The Docker daemon is that of DOCKER_CONTEXT or DOCKER_HOST, as for the docker CLI.
set -euo pipefail

usage() {
    echo "usage: $0 up|down|logs <gnuworld.env>" >&2
    exit 2
}

[[ $# -eq 2 ]] || usage
action=$1
env_file=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
[[ -f "$env_file" ]] || { echo "$0: no env file $2" >&2; exit 1; }
cd "$(dirname "$0")/.."

net=$(sed -n 's/^IRCU3_NET=//p' "$env_file")
[[ -n "$net" ]] || { echo "$0: $env_file names no IRCU3_NET" >&2; exit 1; }
# ircu3-<run id> -> gwlink-<run id>
export GW_PROJECT=${GW_PROJECT:-gwlink-${net#ircu3-}}
export GW_PULL_POLICY=missing
export GW_IMAGE=${GW_IMAGE:-ircu3-gw/gnuworld:latest}
export GW_LOG_DIR=${GW_LOG_DIR:-./logs-$GW_PROJECT}
# Postgres on the Docker VM's loopback, away from the default project's 35432.
export GW_DB_PORT=${GW_DB_PORT:-35433}

compose() {
    docker compose -p "$GW_PROJECT" --env-file "$env_file" "$@"
}

case "$action" in
    up)
        docker image inspect "$GW_IMAGE" >/dev/null 2>&1 \
            || { echo "$0: image $GW_IMAGE missing: docker compose build (in this directory)" >&2; exit 1; }
        # The gateway's [p10] network_features must equal GNUWorld's NEW_IRCU_FEATURES.
        want=$(sed -n 's/^GNUWORLD_NEW_IRCU_FEATURES=//p' "$env_file")
        have=$(docker image inspect -f '{{index .Config.Labels "org.ircu3.gnuworld.new-ircu-features"}}' "$GW_IMAGE")
        if [[ -n "$want" && -n "$have" && "$want" != "$have" ]]; then
            echo "$0: $GW_IMAGE has NEW_IRCU_FEATURES=$have, the gateway pairs with $want ([p10] network_features)" >&2
            exit 1
        fi
        mkdir -p "$GW_LOG_DIR"
        compose up -d
        echo "GNUWorld $GW_PROJECT-gnuworld on $net; logs in $GW_LOG_DIR (socket.log is the P10 traffic)"
        ;;
    down)
        compose down -v
        rm -rf "$GW_LOG_DIR"
        ;;
    logs)
        compose logs -f gnuworld
        ;;
    *)
        usage
        ;;
esac
