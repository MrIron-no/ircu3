#!/bin/bash
# Render the GNUWorld conf templates from the environment, then hand over to
# the stock entrypoint (TLS cert generation + runuser gnuworld).
#
# Templates: /gnuworld/etc-template/*.conf (read-only bind of ./etc/gnuworld).
# Output:    /gnuworld/etc/*.conf (inside the container only).
# Every @@GW_<NAME>@@ is replaced with the value of $GW_<NAME>; an unset
# variable that a template uses is a fatal error, so nothing links with a
# half-rendered config.
set -euo pipefail

SRC=/gnuworld/etc-template
DST=/gnuworld/etc
VARS=(GW_UPLINK_HOST GW_UPLINK_PORT GW_UPLINK_PASSWORD GW_SERVER_NAME
      GW_SERVER_DESC GW_NUMERIC GW_TLS GW_HIDDEN_HOST_SUFFIX GW_DS_CONSOLE GW_DS_GLINE)

esc() { printf '%s' "$1" | sed -e 's/[\/&|]/\\&/g'; }

mkdir -p "$DST/certs" /gnuworld/log
sed_args=()
for v in "${VARS[@]}"; do
  if [[ -z "${!v+x}" ]]; then
    echo "render-and-run: $v is not set" >&2
    exit 1
  fi
  sed_args+=(-e "s|@@${v}@@|$(esc "${!v}")|g")
done

for f in "$SRC"/*; do
  [[ -f "$f" ]] || continue
  sed "${sed_args[@]}" "$f" > "$DST/$(basename "$f")"
done

if left=$(grep -n '@@GW_[A-Z_]*@@' "$DST"/*.conf | grep -v '^[^:]*:[0-9]*:#'); then
  echo "render-and-run: unrendered placeholders:" >&2
  echo "$left" >&2
  exit 1
fi

# GNUWorld master builds openchanfix as libchanfix.la; the template names libopenchanfix.la.
if [[ ! -e /gnuworld/lib/libopenchanfix.la && -e /gnuworld/lib/libchanfix.la ]]; then
  sed -i 's|^module = libopenchanfix.la |module = libchanfix.la |' "$DST/gnuworld.conf"
fi

chown -R gnuworld:gnuworld "$DST" /gnuworld/log || true

echo "render-and-run: uplink ${GW_UPLINK_HOST}:${GW_UPLINK_PORT} tls=${GW_TLS}" \
     "as ${GW_SERVER_NAME} numeric ${GW_NUMERIC}"

# Stock entrypoint runs: ./gnuworld -c -f /gnuworld/etc/gnuworld.conf "$@"
# -c keeps it in the foreground with its console on stdout (docker logs);
# debug.log and socket.log go to the log dir instead of the cwd (/gnuworld/bin).
exec /usr/local/bin/gnuworld-entrypoint.sh \
  -d /gnuworld/log/debug.log -l /gnuworld/log/socket.log "$@"
