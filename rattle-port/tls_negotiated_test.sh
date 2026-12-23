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
rattle-mac build rattle-port/tls_negotiated_fixture.rt -o "$tmp/client"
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

printf '%s\n' "$out" > "$dir/client.out"
python3 rattle-port/tls_cert_evidence_check.py "$dir/client.out" "$dir/server.log"
normalized=$(sed -n 's/^fixture normalized: //p' "$dir/client.out")
rust=$(sed -n 's/^fixture negotiated: //p' "$dir/server.log")
[ -n "$normalized" ] && [ "$normalized" = "$rust" ]

client_names=$(printf "%s\n" "$out" | sed -n "s/^fixture names: //p")
rust_names=$(sed -n "s/^fixture names rust: //p" "$dir/server.log")
[ -n "$client_names" ] && [ "$client_names" = "$rust_names" ]
for mode in multi empty chain; do
    export PQC_FIXTURE_DN="$mode"
  if [ "$mode" = chain ]; then export PQC_FIXTURE_SEND_CHAIN=1; expected=2; else unset PQC_FIXTURE_SEND_CHAIN; expected=1; fi
    start_server "name-$mode"
    out=$("$tmp/client" "$port" "$dir/ca.pem" localhost)
    finish_server
    [ "$server_rc" -eq 0 ]
  client_chain=$(printf "%s\n" "$out" | sed -n "s/^fixture chain length: //p")
  server_chain=$(sed -n "s/^fixture sent chain length: //p" "$dir/server.log")
  [ "$client_chain" = "$expected" ] && [ "$server_chain" = "$expected" ]
    printf "%s\n" "$out" | grep -q '^fixture handshake complete; verify_error=0$'
    printf '%s\n' "$out" > "$dir/client.out"
python3 rattle-port/tls_cert_evidence_check.py "$dir/client.out" "$dir/server.log"
normalized=$(sed -n 's/^fixture normalized: //p' "$dir/client.out")
rust=$(sed -n 's/^fixture negotiated: //p' "$dir/server.log")
[ -n "$normalized" ] && [ "$normalized" = "$rust" ]

client_names=$(printf "%s\n" "$out" | sed -n 's/^fixture names: //p')
    rust_names=$(sed -n 's/^fixture names rust: //p' "$dir/server.log")
    if [ -z "$client_names" ] || [ "$client_names" != "$rust_names" ]; then echo "name mismatch: $client_names / $rust_names" >&2; exit 1; fi
done
unset PQC_FIXTURE_SEND_CHAIN
export PQC_FIXTURE_DN=unsupported
start_server name-unsupported
if out=$("$tmp/client" "$port" "$dir/ca.pem" localhost 2>"$dir/client.err"); then
    echo "unsupported OID unexpectedly accepted" >&2; exit 1
else
    client_rc=$?
fi
finish_server
[ "$server_rc" -eq 0 ] && [ "$client_rc" -eq 12 ]
grep -q 'evidence error: unsupported name OID' "$dir/client.err"
unset PQC_FIXTURE_DN
echo "negotiated and certificate evidence fixtures matched: default, multi, empty, chain; unsupported OID rejected"
