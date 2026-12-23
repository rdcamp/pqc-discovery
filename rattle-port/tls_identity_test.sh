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
rattle-mac build rattle-port/tls_identity_fixture.rt -o "$tmp/client"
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
start_server dns
"$tmp/client" "$port" "$dir/ca.pem" localhost
finish_server
[ "$server_rc" -eq 0 ]
grep -Fq 'fixture sni: Some("localhost")' "$dir/server.log"
start_server wrong-dns
if "$tmp/client" "$port" "$dir/ca.pem" wrong.example; then echo "wrong DNS identity accepted" >&2; exit 1; else rc=$?; fi
[ "$rc" -eq 6 ]
finish_server
[ "$server_rc" -ne 0 ]
export PQC_FIXTURE_IP_SAN=1
for ip in 127.0.0.1 ::1; do
    start_server "ip-$(echo "$ip" | tr ':' '_')"
    "$tmp/client" "$port" "$dir/ca.pem" "$ip"
    finish_server
    [ "$server_rc" -eq 0 ]
    grep -Fq 'fixture sni: None' "$dir/server.log"
done
start_server wrong-ip
if "$tmp/client" "$port" "$dir/ca.pem" 127.0.0.2; then echo "wrong IP identity accepted" >&2; exit 1; else rc=$?; fi
[ "$rc" -eq 6 ]
finish_server
[ "$server_rc" -ne 0 ]
unset PQC_FIXTURE_IP_SAN
start_server no-ip-san
if "$tmp/client" "$port" "$dir/ca.pem" 127.0.0.1; then echo "DNS-only certificate accepted for IP" >&2; exit 1; else rc=$?; fi
[ "$rc" -eq 6 ]
finish_server
[ "$server_rc" -ne 0 ]
echo "loopback identity diagnostics passed"
export PQC_FIXTURE_IDENTITY_MODE=cn-only
start_server cn-only
if "$tmp/client" "$port" "$dir/ca.pem" localhost; then echo "CN-only certificate accepted" >&2; exit 1; else rc=$?; fi
[ "$rc" -eq 6 ]
finish_server
[ "$server_rc" -ne 0 ]
export PQC_FIXTURE_IDENTITY_MODE=partial
start_server partial-wildcard
if "$tmp/client" "$port" "$dir/ca.pem" foo.example.test; then echo "partial wildcard accepted" >&2; exit 1; else rc=$?; fi
[ "$rc" -eq 6 ]
finish_server
[ "$server_rc" -ne 0 ]
export PQC_FIXTURE_IDENTITY_MODE=wildcard
start_server full-wildcard
"$tmp/client" "$port" "$dir/ca.pem" foo.example.test
finish_server
[ "$server_rc" -eq 0 ]
unset PQC_FIXTURE_IDENTITY_MODE
echo "loopback hostname policy diagnostics passed"
