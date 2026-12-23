#!/bin/sh
# Loopback-only regression for selected empty and unavailable TLS roots.
set -eu
tmp=$(mktemp -d)
tmp=$(cd "$tmp" && pwd -P)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT HUP INT TERM
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server
rattle-mac build rattle-port/pqc.rt -o "$tmp/pqc"
server=rattle-port/rust-fixture/target/debug/tls-loopback-server
for mode in file dir missing trusted; do
dir="$tmp/$mode"
mkdir "$dir"
env -i PATH="$PATH" PQC_FIXTURE_GROUP=X25519MLKEM768 PQC_FIXTURE_TWO_CLIENTS=1 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
pid=$!
i=0
while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
if [ ! -s "$dir/port" ] || [ ! -s "$dir/ca.pem" ]; then cat "$dir/server.log"; exit 1; fi
port=$(cat "$dir/port")
case "$mode" in
file) : >"$dir/empty"; setting="SSL_CERT_FILE=$dir/empty"; expected=untrusted ;;
dir) mkdir "$dir/empty"; setting="SSL_CERT_DIR=$dir/empty"; expected=untrusted ;;
missing) setting="SSL_CERT_FILE=$dir/missing"; expected=unknown ;;
trusted) setting="SSL_CERT_FILE=$dir/ca.pem"; expected=trusted ;;
esac
echo "Checking $mode"
env -i PATH="$PATH" "$setting" "$tmp/pqc" --tls="localhost:$port" --format=json >"$dir/out.json" 2>"$dir/client.log"
python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["findings"]; assert len(f)==2; assert {x["probe"] for x in f}=={"tls","tls_hybrid"}; assert all(x["status"]=="observed" and x["evidence"]["certificate_trust"]==sys.argv[2] and x["evidence"]["key_exchange"]=="X25519MLKEM768" for x in f), f' "$dir/out.json" "$expected"
wait "$pid"
pid=
done
echo "empty-root regression passed"
