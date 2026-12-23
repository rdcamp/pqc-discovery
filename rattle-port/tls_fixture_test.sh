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
rattle-mac build rattle-port/tls_verified_fixture.rt -o "$tmp/client"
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
start_server trusted
"$tmp/client" "$port" "$dir/ca.pem" localhost
trusted_ca="$dir/ca.pem"
finish_server
[ "$server_rc" -eq 0 ]
grep -q "fixture handshake complete" "$dir/server.log"
start_server wrong-host
if "$tmp/client" "$port" "$dir/ca.pem" wrong.example; then echo "wrong host unexpectedly accepted" >&2; exit 1; else rc=$?; fi
[ "$rc" -eq 6 ]
finish_server
[ "$server_rc" -ne 0 ]
grep -q "AlertReceived(BadCertificate)" "$dir/server.log"
start_server unknown-ca
if "$tmp/client" "$port" "$trusted_ca" localhost; then echo "unknown CA unexpectedly accepted" >&2; exit 1; else rc=$?; fi
[ "$rc" -eq 6 ]
finish_server
[ "$server_rc" -ne 0 ]
grep -q "AlertReceived(UnknownCA)" "$dir/server.log"
echo "loopback TLS fixture cases passed"
rattle-mac build rattle-port/tls_inventory_fixture.rt -o "$tmp/inventory"
start_server inventory-trusted
out=$("$tmp/inventory" "$port" "$dir/ca.pem" localhost)
[ "$out" = "fixture handshake complete; verify_error=0" ]
inventory_ca="$dir/ca.pem"
finish_server; [ "$server_rc" -eq 0 ]
start_server inventory-wrong-host
out=$("$tmp/inventory" "$port" "$dir/ca.pem" wrong.example)
[ "$out" = "fixture handshake complete; verify_error=62" ]
finish_server; [ "$server_rc" -eq 0 ]
start_server inventory-unknown-ca
out=$("$tmp/inventory" "$port" "$inventory_ca" localhost)
[ "$out" = "fixture handshake complete; verify_error=18" ]
finish_server; [ "$server_rc" -eq 0 ]
echo "loopback inventory callback cases passed"
# Extra loopback trust diagnostics. Never authenticate with the inventory client.
export PQC_FIXTURE_DN=chain PQC_FIXTURE_SEND_CHAIN=1
start_server chain-verified
"$tmp/client" "$port" "$dir/ca.pem" localhost
finish_server
[ "$server_rc" -eq 0 ]
grep -q "fixture handshake complete" "$dir/server.log"
start_server chain-inventory
out=$("$tmp/inventory" "$port" "$dir/ca.pem" localhost)
[ "$out" = "fixture handshake complete; verify_error=0" ]
finish_server
[ "$server_rc" -eq 0 ]
unset PQC_FIXTURE_DN PQC_FIXTURE_SEND_CHAIN
export PQC_FIXTURE_NOT_AFTER=1577836800
start_server expired-verified
if "$tmp/client" "$port" "$dir/ca.pem" localhost; then echo "expired certificate unexpectedly accepted" >&2; exit 1; else rc=$?; fi
[ "$rc" -eq 6 ]
finish_server
[ "$server_rc" -ne 0 ]
start_server expired-inventory
out=$("$tmp/inventory" "$port" "$dir/ca.pem" localhost)
[ "$out" = "fixture handshake complete; verify_error=10" ]
finish_server
[ "$server_rc" -eq 0 ]
start_server expired-wrong-host
out=$("$tmp/inventory" "$port" "$dir/ca.pem" wrong.example)
case "$out" in "fixture handshake complete; verify_error=0") echo "multiple errors unexpectedly reported trusted" >&2; exit 1;; "fixture handshake complete; verify_error="*) ;; *) echo "unexpected output: $out" >&2; exit 1;; esac
finish_server
[ "$server_rc" -eq 0 ]
unset PQC_FIXTURE_NOT_AFTER
echo "loopback chain and expiry diagnostics passed (multi-error detail: $out)"
