#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-pem.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac run rattle-port/tls_pem_test.rt
rattle-mac run rattle-port/tls_pem_io_test.rt
rattle-mac build rattle-port/tls_pem_fixture.rt -o "$tmp/fixture"
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin native-roots-reference
python3 rattle-port/tls_pem_diff_test.py "$tmp/fixture" rattle-port/rust-fixture/target/debug/native-roots-reference
