#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-pinned-pem.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_pinned_dir_pem_fixture.rt -o "$tmp/fixture"
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin native-roots-reference
python3 rattle-port/tls_pinned_dir_pem_test.py "$tmp/fixture" rattle-port/rust-fixture/target/debug/native-roots-reference
