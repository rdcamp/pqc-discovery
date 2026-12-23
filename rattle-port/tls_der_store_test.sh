#!/bin/sh
# Loopback-only diagnostic; the callback continues verification errors.
set -eu
unset PQC_FIXTURE_BAD_SIGNATURE PQC_FIXTURE_CN PQC_FIXTURE_GROUP PQC_FIXTURE_IDENTITY_MODE PQC_FIXTURE_IP_SAN PQC_FIXTURE_NOT_AFTER PQC_FIXTURE_SNI PQC_FIXTURE_STALL_MS PQC_FIXTURE_TRICKLE_MS PQC_FIXTURE_TWO_CLIENTS
tmp=$(mktemp -d)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT HUP INT TERM
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server
rattle-mac build rattle-port/tls_der_store_fixture.rt -o "$tmp/check"
rattle-mac build rattle-port/tls_der_store_loopback_fixture.rt -o "$tmp/client"
openssl=/opt/homebrew/opt/openssl/bin/openssl
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/key.pem" -out "$tmp/wrong.pem" -subj /CN=other -days 1 >/dev/null 2>&1
"$openssl" x509 -in "$tmp/wrong.pem" -outform DER -out "$tmp/wrong.der"
"$tmp/check" "$tmp/wrong.der"
env -u SSL_CERT_FILE -u SSL_CERT_DIR "$tmp/check" --native
for case_name in matched wrong; do
    dir="$tmp/$case_name"; mkdir "$dir"
    PQC_FIXTURE_GROUP=X25519MLKEM768 rattle-port/rust-fixture/target/debug/tls-loopback-server "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
    pid=$!
    i=0
    while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ] || { cat "$dir/server.log" >&2; exit 1; }
    "$openssl" x509 -in "$dir/ca.pem" -outform DER -out "$dir/ca.der"
    anchor="$dir/ca.der"; expected=0
    if [ "$case_name" = wrong ]; then anchor="$tmp/wrong.der"; expected=18; fi
    if "$tmp/client" "$(cat "$dir/port")" "$anchor" localhost >"$dir/client.log" 2>"$dir/client.err"; then client_rc=0; else client_rc=$?; fi
    if wait "$pid"; then server_rc=0; else server_rc=$?; fi
    pid=
    [ "$client_rc" -eq 0 ] && [ "$server_rc" -eq 0 ] && grep -q "verify_error=$expected" "$dir/client.log" && grep -q 'group=X25519MLKEM768' "$dir/client.log" || { cat "$dir/client.log" "$dir/client.err" "$dir/server.log" >&2; exit 1; }
done
echo 'DER store loopback checks passed'
