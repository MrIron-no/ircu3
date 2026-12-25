#!/bin/sh
# Prints the version id of the work tree the way the ircu3-version crate's build script derives it from git: the
# release tag HEAD is exactly at, else the 12-hex revision, with `-dirty` while tracked files have uncommitted
# changes. Image builds pass it as `--build-arg IRCU3_VERSION`, because `.dockerignore` keeps `.git` out of the build
# context. Prints nothing outside a git work tree, and the binaries then report `ircu3-unknown`.
set -eu
rev=$(git rev-parse HEAD 2>/dev/null) || exit 0
rev=$(printf '%.12s' "$rev")
if git --no-optional-locks diff --quiet HEAD -- 2>/dev/null; then
    tag=$(git describe --tags --exact-match --match 'v[0-9]*' HEAD 2>/dev/null || true)
    echo "${tag:-$rev}"
else
    echo "$rev-dirty"
fi
