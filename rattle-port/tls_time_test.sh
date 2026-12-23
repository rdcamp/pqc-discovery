#!/bin/sh
unset PQC_FIXTURE_GROUP
# Loopback-only fixture; run from the project root.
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
rattle-mac build rattle-port/tls_time_fixture.rt -o "$tmp/client"
start_server() {
  dir="$tmp/$1"; mkdir "$dir"
  rattle-port/rust-fixture/target/debug/tls-loopback-server "$dir/ca.pem" > "$dir/port" 2> "$dir/server.log" &
  pid=$!
  i=0; while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
  [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ]
  port=$(cat "$dir/port")
}
finish_server() {
  if wait "$pid"; then server_rc=0; else server_rc=$?; fi
  pid=
}
start_server metadata
out=$("$tmp/client" "$port" "$dir/ca.pem" localhost)
printf "%s\n" "$out"
finish_server
[ "$server_rc" -eq 0 ]
grep -q "fixture handshake complete" "$dir/server.log"
cat "$dir/server.log"
client_meta=$(printf "%s\n" "$out" | sed -n "s/^fixture metadata: //p")
server_meta=$(sed -n "s/^fixture negotiated: //p" "$dir/server.log" | sed "s/protocol=TLSv1_3/version=TLSv1.3/; s/cipher=TLS13_/cipher=TLS_/")
[ -n "$client_meta" ] && [ "$client_meta" = "$server_meta" ]
printf "%s\n" "$out" | grep -q "^fixture handshake complete; verify_error=0$"
printf "%s\n" "$out" | grep -Eq "^fixture certificate: public_key_oid=[0-9]+([.][0-9]+)+ signature_oid=[0-9]+([.][0-9]+)+$"
client_oid=$(printf "%s\n" "$out" | sed -n "s/^fixture certificate: //p")
rust_oid=$(sed -n "s/^fixture certificate rust: //p" "$dir/server.log")
[ -n "$client_oid" ] && [ "$client_oid" = "$rust_oid" ]

client_time=$(printf "%s\n" "$out" | sed -n "s/^fixture validity: //p")
rust_time=$(sed -n "s/^fixture validity rust: //p" "$dir/server.log")
[ -n "$client_time" ] && [ "$client_time" = "$rust_time" ]
# Synthetic validity dates across months and the UTCTime/GeneralizedTime boundary.
count=0
for ts in $(python3 -c 'from datetime import datetime, timezone; dates=[datetime(2030,m,1 if m%2 else 28,m,m*3,59,tzinfo=timezone.utc) for m in range(1,13)]+[datetime(2049,12,31,23,59,59,tzinfo=timezone.utc),datetime(2050,1,1,tzinfo=timezone.utc),datetime(2400,2,29,12,34,56,tzinfo=timezone.utc)]; print(" ".join(str(int(x.timestamp())) for x in dates))'); do
    export PQC_FIXTURE_NOT_AFTER="$ts"
    start_server "date-$ts"
    out=$("$tmp/client" "$port" "$dir/ca.pem" localhost)
    finish_server
    [ "$server_rc" -eq 0 ]
    printf "%s\n" "$out" | grep -q '^fixture handshake complete; verify_error=0$'
    client_time=$(printf "%s\n" "$out" | sed -n 's/^fixture validity: //p')
    rust_time=$(sed -n 's/^fixture validity rust: //p' "$dir/server.log")
    if [ -z "$client_time" ] || [ "$client_time" != "$rust_time" ]; then echo "date mismatch $ts: $client_time / $rust_time" >&2; exit 1; fi
    count=$((count+1))
done
unset PQC_FIXTURE_NOT_AFTER
echo "validity dates matched: $count"
