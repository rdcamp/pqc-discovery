#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-openat-pin.XXXXXX")
trap 'rm -f "$tmp/fixture"; rmdir "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_openat_pin_fixture.rt -o "$tmp/fixture"
python3 rattle-port/tls_openat_pin_test.py "$tmp/fixture"
