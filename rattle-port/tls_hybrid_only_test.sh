#!/bin/sh
# Loopback-only diagnostic; never use this client to authenticate a peer.
set -eu
unset PQC_FIXTURE_BAD_SIGNATURE PQC_FIXTURE_DN PQC_FIXTURE_GROUP PQC_FIXTURE_IDENTITY_MODE PQC_FIXTURE_IP_SAN PQC_FIXTURE_NOT_AFTER PQC_FIXTURE_SEND_CHAIN PQC_FIXTURE_STALL_MS PQC_FIXTURE_TRICKLE_MS PQC_FIXTURE_TWO_CLIENTS
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server
tmp=$(mktemp -d)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT HUP INT TERM
rattle-mac build rattle-port/tls_hybrid_only_fixture.rt -o "$tmp/client"
for group in X25519MLKEM768 X25519; do
    dir="$tmp/$group"; mkdir "$dir"
    PQC_FIXTURE_GROUP="$group" rattle-port/rust-fixture/target/debug/tls-loopback-server "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
    pid=$!
    i=0; while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ] || { cat "$dir/server.log"; exit 1; }
    port=$(cat "$dir/port")
    if "$tmp/client" "$port" "$dir/ca.pem" localhost >"$dir/client.log" 2>"$dir/client.err"; then client_rc=0; else client_rc=$?; fi
    if wait "$pid"; then server_rc=0; else server_rc=$?; fi
    pid=
    if [ "$group" = X25519MLKEM768 ]; then
        [ "$client_rc" -eq 0 ] && [ "$server_rc" -eq 0 ] || { cat "$dir/client.log" "$dir/client.err" "$dir/server.log"; exit 1; }
        grep -q 'group=X25519MLKEM768' "$dir/client.log"
        grep -q 'group=X25519MLKEM768' "$dir/server.log"
    else
        [ "$client_rc" -ne 0 ] || { echo 'unexpected hybrid fallback'; exit 1; }
        if grep -q 'fixture handshake complete' "$dir/server.log"; then echo 'unexpected server success'; exit 1; fi
    fi
done
echo 'hybrid-only loopback success and classical-only rejection passed'
