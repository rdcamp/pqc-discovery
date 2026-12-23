#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-roots.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_native_roots_probe.rt -o "$tmp/probe"
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin native-roots-reference
"$tmp/probe" > "$tmp/rattle" 2> "$tmp/rattle.err"
env -u SSL_CERT_FILE -u SSL_CERT_DIR rattle-port/rust-fixture/target/debug/native-roots-reference > "$tmp/rust" 2> "$tmp/rust.err"
grep -qx 'errors=0' "$tmp/rattle.err"
grep -qx 'errors=0' "$tmp/rust.err"
test -s "$tmp/rattle"
cmp "$tmp/rattle" "$tmp/rust"
sed '$d' "$tmp/rattle" > "$tmp/dropped"
if cmp -s "$tmp/dropped" "$tmp/rust"; then echo 'negative control failed' >&2; exit 1; fi
echo 'native roots comparison passed'
