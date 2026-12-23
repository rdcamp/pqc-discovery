#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-trust-inputs-test.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_trust_inputs_fixture.rt -o "$tmp/fixture"
python3 rattle-port/tls_trust_inputs_test.py "$tmp/fixture"
