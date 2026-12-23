#!/bin/sh
unset PQC_FIXTURE_GROUP
set -eu
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server --bin tls-inventory-client
tmp=$(mktemp -d)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT HUP INT TERM
rattle-mac build rattle-port/tls_inventory_fixture.rt -o "$tmp/inventory"
server=rattle-port/rust-fixture/target/debug/tls-loopback-server
rustclient=rattle-port/rust-fixture/target/debug/tls-inventory-client
for mode in good bad good-untrusted bad-untrusted; do
    dir="$tmp/$mode"; mkdir "$dir"
    if [ "${mode#bad}" != "$mode" ]; then
        env -i PATH="$PATH" PQC_FIXTURE_TWO_CLIENTS=1 PQC_FIXTURE_BAD_SIGNATURE=1 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
    else
        env -i PATH="$PATH" PQC_FIXTURE_TWO_CLIENTS=1 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
    fi
    pid=$!
    i=0; while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ] || { cat "$dir/server.log"; exit 1; }
    port=$(cat "$dir/port")
    anchor="$dir/ca.pem"
    case "$mode" in *-untrusted) anchor="$tmp/good/ca.pem";; esac
    if "$tmp/inventory" "$port" "$anchor" localhost >"$dir/openssl.out" 2>"$dir/openssl.err"; then rc=0; else rc=$?; fi
    "$rustclient" "$port" "$anchor" >"$dir/rust.json"
    wait "$pid"; pid=
    echo "$mode: OpenSSL exit=$rc; Rust $(cat "$dir/rust.json")"
    if [ "${mode#good}" != "$mode" ]; then
        [ "$rc" -eq 0 ]; if [ "$mode" = good ]; then code=0; trust=trusted; else code=18; trust=untrusted; fi
        grep -q "verify_error=$code" "$dir/openssl.out"
        expected=observed
    else
        [ "$rc" -eq 6 ]; expected=unknown; trust=unused
        grep -q 'fixture handshake error' "$dir/server.log"
    fi
    python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["status"] == sys.argv[2], d; assert (d["evidence"]["certificate_trust"] == sys.argv[3] if sys.argv[2] == "observed" else "BadSignature" in d["evidence"]["error"]), d' "$dir/rust.json" "$expected" "$trust"
done
echo 'loopback signature diagnostics passed'
