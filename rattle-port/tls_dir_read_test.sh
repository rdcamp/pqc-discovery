#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-dir-read-test.XXXXXXXX")
trap 'rm -f "$tmp/fixture"; rmdir "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_dir_read_fixture.rt -o "$tmp/fixture"
python3 rattle-port/tls_dir_read_test.py "$tmp/fixture"
