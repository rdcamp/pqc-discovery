#!/bin/sh
# Loopback-only comparison; the OpenSSL callback is diagnostic, not authentication.
set -eu
raw=$(mktemp -d)
tmp=$(cd "$raw" && pwd -P)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$raw"; }
trap cleanup EXIT HUP INT TERM
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server --bin tls-inventory-client
rattle-mac build rattle-port/tls_owned_finding_fixture.rt -o "$tmp/owned"
server=rattle-port/rust-fixture/target/debug/tls-loopback-server
rustclient=rattle-port/rust-fixture/target/debug/tls-inventory-client
for mode in trusted untrusted wrong-name expired chain; do
    dir="$tmp/$mode"; mkdir "$dir"
    if [ "$mode" = wrong-name ]; then
    env -i PATH="$PATH" PQC_FIXTURE_TWO_CLIENTS=1 PQC_FIXTURE_IDENTITY_MODE=partial "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
elif [ "$mode" = chain ]; then
    env -i PATH="$PATH" PQC_FIXTURE_TWO_CLIENTS=1 PQC_FIXTURE_DN=chain "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
elif [ "$mode" = expired ]; then
    env -i PATH="$PATH" PQC_FIXTURE_TWO_CLIENTS=1 PQC_FIXTURE_NOT_AFTER=1000000000 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
else
    env -i PATH="$PATH" PQC_FIXTURE_TWO_CLIENTS=1 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
fi
    pid=$!
    i=0
    while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    if [ ! -s "$dir/port" ] || [ ! -s "$dir/ca.pem" ]; then cat "$dir/server.log"; exit 1; fi
    port=$(cat "$dir/port")
    if [ "$mode" = trusted ] || [ "$mode" = chain ]; then anchor="$dir/ca.pem"; code=0; status=trusted; elif [ "$mode" = wrong-name ]; then anchor="$dir/ca.pem"; code=62; status=untrusted; elif [ "$mode" = expired ]; then anchor="$dir/ca.pem"; code=10; status=untrusted; else anchor="$tmp/trusted/ca.pem"; code=18; status=untrusted; fi
    override="$tmp/missing.pem"; if [ "$mode" = untrusted ]; then override="$dir/ca.pem"; fi
    if ! env -i PATH="$PATH" SSL_CERT_FILE="$override" SSL_CERT_DIR= PQC_FIXTURE_CA_FILE="$anchor" "$tmp/owned" "$port" --ca-pem localhost >"$dir/owned.out" 2>"$dir/owned.err"; then cat "$dir/owned.out" "$dir/owned.err"; exit 1; fi
    if ! env -i PATH="$PATH" SSL_CERT_FILE="$override" SSL_CERT_DIR= "$rustclient" "$port" "$anchor" >"$dir/rust.json"; then cat "$dir/server.log"; exit 1; fi
    python3 rattle-port/tls_finding_compare.py "$dir/owned.out" "$dir/rust.json" "$status" "$code"
    wait "$pid"
    pid=
done
# Verify the comparison fails on a changed selected field.
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["evidence"]["certificate_subject"]="altered"; json.dump(d,open(sys.argv[2],"w"))' "$tmp/trusted/rust.json" "$tmp/bad.json"
if python3 rattle-port/tls_finding_compare.py "$tmp/trusted/owned.out" "$tmp/bad.json" trusted 0 >/dev/null 2>&1; then
    echo "comparison failed to detect mutation" >&2; exit 1
fi
echo "negative control rejected"
