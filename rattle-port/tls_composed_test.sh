#!/bin/sh
# Loopback-only composition test; do not use this client to authenticate a peer.
set -eu
unset PQC_FIXTURE_BAD_SIGNATURE PQC_FIXTURE_DN PQC_FIXTURE_GROUP PQC_FIXTURE_IDENTITY_MODE PQC_FIXTURE_IP_SAN PQC_FIXTURE_NOT_AFTER PQC_FIXTURE_SEND_CHAIN PQC_FIXTURE_STALL_MS PQC_FIXTURE_TRICKLE_MS PQC_FIXTURE_TWO_CLIENTS
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server
tmp=$(mktemp -d)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT HUP INT TERM
rattle-mac build rattle-port/tls_composed_fixture.rt -o "$tmp/client"
fail() { echo "$case_name: $1" >&2; cat "$dir/client.log" "$dir/client.err" "$dir/server.log" >&2; exit 1; }
for case_name in dns ip wrong classical stall; do
  dir="$tmp/$case_name"; mkdir "$dir"
  group=X25519MLKEM768; host=localhost
  unset PQC_FIXTURE_IP_SAN PQC_FIXTURE_STALL_MS
  case "$case_name" in
    ip) host=127.0.0.1; export PQC_FIXTURE_IP_SAN=1 ;;
    wrong) host=wrong.example ;;
    classical) group=X25519 ;;
    stall) export PQC_FIXTURE_STALL_MS=2000 ;;
  esac
  PQC_FIXTURE_GROUP="$group" rattle-port/rust-fixture/target/debug/tls-loopback-server "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
  pid=$!
  i=0; while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
  [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ] || { cat "$dir/server.log"; exit 1; }
  port=$(cat "$dir/port")
  if "$tmp/client" "$port" "$dir/ca.pem" "$host" >"$dir/client.log" 2>"$dir/client.err"; then client_rc=0; else client_rc=$?; fi
  if wait "$pid"; then server_rc=0; else server_rc=$?; fi
  pid=
  case "$case_name" in
    dns|ip|wrong)
      [ "$client_rc" -eq 0 ] && [ "$server_rc" -eq 0 ] || { cat "$dir/client.log" "$dir/client.err" "$dir/server.log"; exit 1; }
      grep -q 'group=X25519MLKEM768' "$dir/client.log" || fail group
      grep -q 'group=X25519MLKEM768' "$dir/server.log" || fail group
      if [ "$case_name" = wrong ]; then grep -q 'verify_error=62' "$dir/client.log"; else grep -q 'verify_error=0' "$dir/client.log"; fi || fail verification
      if [ "$case_name" = ip ]; then grep -q 'fixture sni: None' "$dir/server.log"; else grep -q "fixture sni: Some(\"$host\")" "$dir/server.log"; fi || fail sni ;;
    classical)
      [ "$client_rc" -ne 0 ] || { echo 'unexpected hybrid fallback'; exit 1; }
      if grep -q 'fixture handshake complete' "$dir/server.log"; then echo 'unexpected server success'; exit 1; fi ;;
    stall)
      [ "$client_rc" -ne 0 ] && grep -q 'operation timed out' "$dir/client.err" || { cat "$dir/client.err" "$dir/server.log"; exit 1; } ;;
  esac
done
echo 'composed loopback cases passed'
