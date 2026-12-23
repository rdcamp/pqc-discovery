#!/bin/sh
# Loopback-only CLI regression for identity, expiry and symlinked CA-path diagnostics.
set -eu
tmp=$(mktemp -d)
tmp=$(cd "$tmp" && pwd -P)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT HUP INT TERM
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server
rattle-mac build rattle-port/pqc.rt -o "$tmp/pqc"
server=rattle-port/rust-fixture/target/debug/tls-loopback-server
for mode in match mismatch symlink expired; do
dir="$tmp/$mode"
mkdir "$dir"
set --; [ "$mode" != expired ] || set -- PQC_FIXTURE_NOT_AFTER=1609459200
env -i PATH="$PATH" PQC_FIXTURE_GROUP=X25519MLKEM768 PQC_FIXTURE_TWO_CLIENTS=1 "$@" "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
pid=$!
i=0
while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
if [ ! -s "$dir/port" ] || [ ! -s "$dir/ca.pem" ]; then cat "$dir/server.log"; exit 1; fi
port=$(cat "$dir/port")
case "$mode" in match) host=localhost; expected=trusted ;; mismatch) host=127.0.0.1; expected=untrusted ;; symlink) host=localhost; expected=unknown ;; expired) host=localhost; expected=untrusted ;; esac
setting="SSL_CERT_FILE=$dir/ca.pem"
[ "$mode" != symlink ] || { ln -s "$dir/ca.pem" "$dir/ca-link.pem"; setting="SSL_CERT_FILE=$dir/ca-link.pem"; }
echo "Checking $mode"
env -i PATH="$PATH" "$setting" "$tmp/pqc" --tls="$host:$port" --format=json >"$dir/out.json" 2>"$dir/client.log"
python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["findings"]; assert len(f)==2; assert {x["probe"] for x in f}=={"tls","tls_hybrid"}; assert all(x["status"]=="observed" and x["evidence"]["certificate_trust"]==sys.argv[2] and x["evidence"]["key_exchange"]=="X25519MLKEM768" for x in f), f' "$dir/out.json" "$expected"
[ "$mode" != symlink ] || python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["findings"]; assert all("symlink in path or symlink loop (not followed)" in x["evidence"]["certificate_trust_detail"] for x in f)' "$dir/out.json"
[ "$mode" != expired ] || python3 -c 'import json,sys; f=json.load(open(sys.argv[1]))["findings"]; assert all(x["evidence"]["certificate_trust_detail"] == "OpenSSL verification result: 10" and x["evidence"]["certificate_not_after_rfc3339"] == "2021-01-01T00:00:00Z" for x in f)' "$dir/out.json"
wait "$pid"
pid=
done
echo "CLI identity and expiry regression passed"
