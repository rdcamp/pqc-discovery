#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-readdir-test.XXXXXXXX")
trap 'rm -f "$tmp/fixture"; rmdir "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_readdir_fixture.rt -o "$tmp/fixture"
python3 rattle-port/tls_readdir_test.py "$tmp/fixture"
