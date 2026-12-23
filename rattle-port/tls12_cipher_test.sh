#!/bin/sh
# Local TLS 1.2 cipher-name comparison; not peer authentication.
set -eu
unset PQC_FIXTURE_BAD_SIGNATURE PQC_FIXTURE_DN PQC_FIXTURE_IDENTITY_MODE PQC_FIXTURE_IP_SAN PQC_FIXTURE_NOT_AFTER PQC_FIXTURE_SEND_CHAIN PQC_FIXTURE_STALL_MS PQC_FIXTURE_TRICKLE_MS PQC_FIXTURE_TWO_CLIENTS
tmp=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server
rattle-mac build rattle-port/tls_negotiated_fixture.rt -o "$tmp/client"
for suite in TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256; do
    mkdir "$tmp/$suite"
    dir="$tmp/$suite"
    PQC_FIXTURE_GROUP=X25519 rattle-port/rust-fixture/target/debug/tls-loopback-server "$dir/ca.pem" tls12 "$suite" > "$dir/port" 2> "$dir/server.log" &
    pid=$!
    i=0
    while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ] && kill -0 "$pid" 2>/dev/null; do sleep 0.05; i=$((i+1)); done
    if [ ! -s "$dir/port" ]; then echo "$suite: server did not start"; cat "$dir/server.log"; exit 1; fi
    port=$(cat "$dir/port")
    if "$tmp/client" "$port" "$dir/ca.pem" localhost > "$dir/client.out" 2> "$dir/client.err"; then rc=0; else rc=$?; fi
    if wait "$pid"; then server_rc=0; else server_rc=$?; fi
    pid=
    echo "suite=$suite client=$rc server=$server_rc"
    grep -E 'fixture (metadata|normalized)' "$dir/client.out" || true
    cat "$dir/client.err"
    grep 'fixture negotiated:' "$dir/server.log" || true
    actual=$(sed -n 's/^fixture normalized: //p' "$dir/client.out")
    expected=$(sed -n 's/^fixture negotiated: //p' "$dir/server.log")
    if [ "$rc" -ne 0 ] || [ "$server_rc" -ne 0 ] || [ -z "$actual" ] || [ "$actual" != "$expected" ]; then
        echo "$suite: metadata mismatch" >&2; exit 1
    fi
    case "$expected" in "protocol=TLSv1_2 cipher=$suite group=X25519") ;; *) echo "$suite: unexpected metadata" >&2; exit 1 ;; esac

done
