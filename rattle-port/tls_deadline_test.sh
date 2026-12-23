#!/bin/sh
unset PQC_FIXTURE_GROUP
# Loopback only; run from the project root.
set -eu
unset PQC_FIXTURE_BAD_SIGNATURE
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server
tmp=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM
rattle-mac build rattle-port/tls_deadline_fixture.rt -o "$tmp/client"
unset PQC_FIXTURE_DN PQC_FIXTURE_SEND_CHAIN PQC_FIXTURE_NOT_AFTER
unset PQC_FIXTURE_STALL_MS PQC_FIXTURE_TRICKLE_MS
start_server() {
    dir="$tmp/$1"
    mkdir "$dir"
    if [ "$1" = trickle ]; then
        PQC_FIXTURE_TRICKLE_MS="$2" rattle-port/rust-fixture/target/debug/tls-loopback-server "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
    else
        PQC_FIXTURE_STALL_MS="$2" rattle-port/rust-fixture/target/debug/tls-loopback-server "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
    fi
    pid=$!
    i=0
    while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ]
    port=$(cat "$dir/port")
}
start_server success 0
"$tmp/client" "$port" "$dir/ca.pem" localhost 1500 >"$dir/client.out" 2>"$dir/client.err"
wait "$pid"
pid=
grep -q 'fixture handshake complete; verify_error=0' "$dir/client.out"
grep -q 'fixture handshake complete' "$dir/server.log"
start_server stall 700
if "$tmp/client" "$port" "$dir/ca.pem" localhost 150 >"$dir/client.out" 2>"$dir/client.err"; then
    echo "silent peer unexpectedly completed" >&2; exit 1
else
    rc=$?
fi
[ "$rc" -eq 6 ]
grep -q 'fixture handshake error: operation timed out' "$dir/client.err"
elapsed=$(sed -n 's/^fixture elapsed_ms=//p' "$dir/client.out")
[ "$elapsed" -ge 120 ] && [ "$elapsed" -lt 600 ]
wait "$pid" || true
pid=
start_server trickle 40
if "$tmp/client" "$port" "$dir/ca.pem" localhost 150 >"$dir/client.out" 2>"$dir/client.err"; then
    echo "trickle unexpectedly completed" >&2; exit 1
else
    rc=$?
fi
[ "$rc" -eq 6 ]
grep -q "fixture handshake error: operation timed out" "$dir/client.err"
trickle_elapsed=$(sed -n "s/^fixture elapsed_ms=//p" "$dir/client.out")
[ "$trickle_elapsed" -ge 120 ] && [ "$trickle_elapsed" -lt 600 ]
wait "$pid" || true
pid=
start_server zero 700
if "$tmp/client" "$port" "$dir/ca.pem" localhost 0 >"$dir/client.out" 2>"$dir/client.err"; then
    echo "zero deadline unexpectedly completed" >&2; exit 1
else
    rc=$?
fi
[ "$rc" -eq 6 ]
grep -q 'fixture handshake error: operation timed out' "$dir/client.err"
wait "$pid" || true
pid=
echo "deadline fixtures: success, silent timeout ${elapsed}ms, zero timeout"
