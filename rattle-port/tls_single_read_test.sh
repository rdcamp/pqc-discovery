#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-single-read-test.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_single_read_fixture.rt -o "$tmp/fixture"
rattle-mac build rattle-port/tls_single_read_limits.rt -o "$tmp/limits"
python3 rattle-port/tls_nofollow_any_test.py "$tmp/fixture" --single-read
python3 rattle-port/tls_single_read_limits_test.py "$tmp/limits"
