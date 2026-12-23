#!/bin/sh
# Loopback-only comparison; the OpenSSL callback is diagnostic, not authentication.
set -eu
unset PQC_FIXTURE_HYBRID
tmp=$(mktemp -d)
tmp=$(cd "$tmp" && pwd -P)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT HUP INT TERM
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server --bin tls-inventory-client
rattle-mac build rattle-port/tls_observe_fixture.rt -o "$tmp/owned"
server=rattle-port/rust-fixture/target/debug/tls-loopback-server
rustclient=rattle-port/rust-fixture/target/debug/tls-inventory-client
for group in X25519MLKEM768; do
for mode in trusted untrusted wrong-name expired chain; do
    dir="$tmp/$group/$mode"; mkdir -p "$dir"
    if [ "$mode" = wrong-name ]; then
    env -i PATH="$PATH" PQC_FIXTURE_GROUP="$group" PQC_FIXTURE_TWO_CLIENTS=1 PQC_FIXTURE_IDENTITY_MODE=partial "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
elif [ "$mode" = chain ]; then
    env -i PATH="$PATH" PQC_FIXTURE_GROUP="$group" PQC_FIXTURE_TWO_CLIENTS=1 PQC_FIXTURE_DN=chain "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
elif [ "$mode" = expired ]; then
    env -i PATH="$PATH" PQC_FIXTURE_GROUP="$group" PQC_FIXTURE_TWO_CLIENTS=1 PQC_FIXTURE_NOT_AFTER=1000000000 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
else
    env -i PATH="$PATH" PQC_FIXTURE_GROUP="$group" PQC_FIXTURE_TWO_CLIENTS=1 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
fi
    pid=$!
    i=0
    while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    if [ ! -s "$dir/port" ] || [ ! -s "$dir/ca.pem" ]; then cat "$dir/server.log"; exit 1; fi
    port=$(cat "$dir/port")
    if [ "$mode" = trusted ] || [ "$mode" = chain ]; then anchor="$dir/ca.pem"; code=0; status=trusted; elif [ "$mode" = wrong-name ]; then anchor="$dir/ca.pem"; code=62; status=untrusted; elif [ "$mode" = expired ]; then anchor="$dir/ca.pem"; code=10; status=untrusted; else anchor="$tmp/$group/trusted/ca.pem"; code=18; status=untrusted; fi
    if ! env PQC_FIXTURE_HYBRID=1 "$tmp/owned" "$port" "$anchor" localhost >"$dir/owned.out" 2>"$dir/owned.err"; then cat "$dir/owned.out" "$dir/owned.err"; exit 1; fi
    if ! env PQC_FIXTURE_HYBRID=1 "$rustclient" "$port" "$anchor" >"$dir/rust.json"; then cat "$dir/server.log"; exit 1; fi
    python3 rattle-port/tls_finding_compare.py "$dir/owned.out" "$dir/rust.json" "$status" "$code"
    wait "$pid"
    pid=
done
done
# Verify the comparison fails on a changed selected field.
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["evidence"]["certificate_subject"]="altered"; json.dump(d,open(sys.argv[2],"w"))' "$tmp/X25519MLKEM768/trusted/rust.json" "$tmp/bad.json"
if python3 rattle-port/tls_finding_compare.py "$tmp/X25519MLKEM768/trusted/owned.out" "$tmp/bad.json" trusted 0 >/dev/null 2>&1; then
    echo "comparison failed to detect mutation" >&2; exit 1
fi
echo "negative control rejected"

# A hybrid-only client must not report an observation for a classical-only server.
dir="$tmp/classical"; mkdir "$dir"
env -i PATH="$PATH" PQC_FIXTURE_GROUP=X25519 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
pid=$!
i=0
while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
if [ ! -s "$dir/port" ] || [ ! -s "$dir/ca.pem" ]; then cat "$dir/server.log"; exit 1; fi
port=$(cat "$dir/port")
if env PQC_FIXTURE_HYBRID=1 "$tmp/owned" "$port" "$dir/ca.pem" localhost >"$dir/out" 2>"$dir/err"; then echo "classical-only negative unexpectedly succeeded" >&2; exit 1; fi
wait "$pid" || true
pid=
if ! grep -q "observe:" "$dir/err" || grep -q "finding-json:" "$dir/out"; then cat "$dir/err"; echo "classical-only negative had unexpected output" >&2; exit 1; fi
echo "classical-only negative rejected"
