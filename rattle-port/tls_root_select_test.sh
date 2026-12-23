#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-root-select-test.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_root_select_fixture.rt -o "$tmp/selector"
rattle-mac build rattle-port/tls_native_roots_probe.rt -o "$tmp/native"
rattle-mac run rattle-port/tls_root_select_mock_test.rt
python3 rattle-port/tls_root_select_test.py "$tmp/selector" "$tmp/native"
