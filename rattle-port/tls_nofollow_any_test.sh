#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-nofollow-any.XXXXXX")
trap 'rm -f "$tmp/fixture"; rmdir "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_nofollow_any_fixture.rt -o "$tmp/fixture"
python3 rattle-port/tls_nofollow_any_test.py "$tmp/fixture"
