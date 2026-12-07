#!/bin/sh
# Build the upstream release image from a pinned recipe and signed Ranger binary.
set -eu
workdir=$(mktemp -d)
trap 'rm -rf "$workdir"' EXIT
git -C "$workdir" init -q
git -C "$workdir" remote add origin https://github.com/apache/ranger-tools.git
git -C "$workdir" fetch --depth 1 origin 18d200c2907401cc666e8dd5e22d4c87b815285c
git -C "$workdir" checkout --detach FETCH_HEAD
docker build --build-arg RANGER_VERSION=2.9.0 \
  -f "$workdir/release/Dockerfile.ranger-pdp" -t warpy/ranger-pdp:2.9.0 "$workdir/release"
