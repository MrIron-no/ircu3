#!/bin/bash
# Sets GNUWorld's NEW_IRCU_FEATURES in the synced build tree (run from docker-incremental-build.sh's POST_SYNC, in
# the work directory): GNUWORLD_NEW_IRCU_FEATURES=1 defines it in include/gnuworld_config.h, 0 leaves the header as
# shipped (#undef). The header keeps the source's timestamp unless the setting changed since the last build, so an
# unchanged setting rebuilds nothing and a changed one rebuilds everything that includes it.
set -euo pipefail

want=${GNUWORLD_NEW_IRCU_FEATURES:-0}
header=include/gnuworld_config.h
stamp=.new-ircu-features

case "$want" in
    0) ;;
    1)
        cp -p "$header" "$header.orig"
        sed -i 's|^#undef NEW_IRCU_FEATURES|#define NEW_IRCU_FEATURES|' "$header"
        touch -r "$header.orig" "$header"
        rm -f "$header.orig"
        grep -q '^#define NEW_IRCU_FEATURES' "$header" \
            || { echo "gnuworld-features: no NEW_IRCU_FEATURES switch in $header" >&2; exit 1; }
        ;;
    *)
        echo "gnuworld-features: GNUWORLD_NEW_IRCU_FEATURES must be 0 or 1, not $want" >&2
        exit 1
        ;;
esac

if [[ "$(cat "$stamp" 2>/dev/null || true)" != "$want" ]]; then
    touch "$header"
    echo "$want" > "$stamp"
fi
echo "==> NEW_IRCU_FEATURES $([[ $want == 1 ]] && echo defined || echo undefined)"
