#!/bin/sh
# PID 1 of the server container. The server is not exec'ed: a hot reload (`ircd upgrade`, SIGUSR2) replaces the
# running server with a new process that the old one started and that outlives it, so the container must not end
# with the first one. This script starts the server with a pidfile (every successor rewrites it), forwards
# SIGTERM/SIGINT to the pid in the pidfile, reaps the processes re-parented to it (each upgraded-away server), and
# exits once no server is left.
#
# The config file picks the program: /etc/ircu3/node.toml runs ircd; /etc/ircu3/gateway.toml runs ircu3-gateway (a
# gateway member, the P10 border).
set -eu

if [ -f /etc/ircu3/gateway.toml ] && [ -f /etc/ircu3/node.toml ]; then
    echo "entrypoint: both /etc/ircu3/node.toml and /etc/ircu3/gateway.toml exist; mount one" >&2
    exit 1
elif [ -f /etc/ircu3/gateway.toml ]; then
    CONFIG=/etc/ircu3/gateway.toml
    BINARY=/usr/local/bin/ircu3-gateway
    # Process names (comm, at most 15 bytes) of the gateway's builds: ircu3-gateway, ircu3-gateway-n(ext).
    PROC=ircu3-gateway
    PIDFILE=${IRCU3_PIDFILE:-/run/ircu3-gateway.pid}
else
    CONFIG=/etc/ircu3/node.toml
    BINARY=/usr/local/bin/ircd
    # Any command name starting with ircd, so an upgrade to another binary name (ircd-next) counts too.
    PROC=ircd
    PIDFILE=${IRCU3_PIDFILE:-/run/ircd.pid}
fi

if [ ! -f "$CONFIG" ]; then
    echo "entrypoint: missing required config file $CONFIG (mount it into the container)" >&2
    exit 1
fi

# The config file holds password hashes (and the admin token, if set) and the keys are the
# server's identity: make them mode 0600. The server refuses a private key that group or others
# can access and a config file they can write (and warns about one they can read). Read-only mounts
# are left as they are.
chmod 0600 "$CONFIG" 2>/dev/null || true
for key in /etc/ircu3/certs/*.key; do
    if [ -f "$key" ]; then
        chmod 0600 "$key" 2>/dev/null || true
    fi
done

# Whether a server process (not a zombie) is left in the container: any command name starting with $PROC.
server_left() {
    for stat in /proc/[0-9]*/stat; do
        line=$(cat "$stat" 2>/dev/null) || continue
        case "$line" in
            *" ($PROC"*") Z "*) ;;
            *" ($PROC"*") "*) return 0 ;;
        esac
    done
    return 1
}

# The pid the pidfile names, if that process runs.
current_pid() {
    pid=$(cat "$PIDFILE" 2>/dev/null) || return 1
    case "$pid" in
        '' | *[!0-9]*) return 1 ;;
    esac
    kill -0 "$pid" 2>/dev/null || return 1
    echo "$pid"
}

# The signal a stop asked for, and the pid it was last sent to: a stop that arrives during an upgrade reaches the
# old process, which may hand over and exit regardless, so the successor gets it once the pidfile names it.
stop_sig=
stopped_pid=

forward() {
    stop_sig=$1
    if pid=$(current_pid); then
        stopped_pid=$pid
        kill "-$stop_sig" "$pid" 2>/dev/null || true
    else
        # Between an upgrade's commit and the successor rewriting the pidfile: tell every server process.
        pkill "-$stop_sig" "^$PROC" 2>/dev/null || true
    fi
}

trap 'forward TERM' TERM
trap 'forward INT' INT

rm -f "$PIDFILE"
"$BINARY" --config "$CONFIG" --pidfile "$PIDFILE" "$@" &
first=$!

# `wait` returns early when a trapped signal arrives, and the shell reaps every exited child meanwhile (the first
# server process and the upgraded-away ones it adopts as PID 1).
status=0
while :; do
    sleep 1 &
    wait $! 2>/dev/null || true
    if [ -n "$first" ] && ! kill -0 "$first" 2>/dev/null; then
        wait "$first" 2>/dev/null && status=0 || status=$?
        first=
    fi
    server_left || break
    if [ -n "$stop_sig" ] && pid=$(current_pid) && [ "$pid" != "$stopped_pid" ]; then
        forward "$stop_sig"
    fi
done
exit "$status"
