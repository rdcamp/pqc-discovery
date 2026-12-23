#!/bin/sh
# Loopback-only diagnostic; the callback is not authentication.
set -eu
raw=$(mktemp -d "${TMPDIR:-/tmp}/pqc-unavailable.XXXXXXXX")
tmp=$(cd "$raw" && pwd -P)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$raw"; }
trap cleanup EXIT HUP INT TERM
cargo build --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server --bin tls-inventory-env-client
rattle-mac build rattle-port/tls_owned_finding_fixture.rt -o "$tmp/owned"
server=rattle-port/rust-fixture/target/debug/tls-loopback-server
rustclient=rattle-port/rust-fixture/target/debug/tls-inventory-env-client
for mode in missing malformed valid; do
    dir="$tmp/$mode"; mkdir "$dir"
    env -i PATH="$PATH" PQC_FIXTURE_TWO_CLIENTS=1 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
    pid=$!
    i=0; while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ] || { cat "$dir/server.log" >&2; exit 1; }
    case "$mode" in
        missing) input="$dir/missing.pem"; status=unknown; code=18 ;;
        malformed) input="$dir/bad.pem"; printf '%s\n' '-----BEGIN CERTIFICATE-----' '!!!!' '-----END CERTIFICATE-----' > "$input"; status=unknown; code=18 ;;
        valid) input="$dir/ca.pem"; status=trusted; code=0 ;;
    esac
    port=$(cat "$dir/port")
    if ! env -i PATH="$PATH" HOME="$HOME" SSL_CERT_FILE="$input" "$tmp/owned" "$port" --unknown-on-selection localhost >"$dir/owned.out" 2>"$dir/owned.err"; then cat "$dir/owned.err" >&2; exit 1; fi
    if [ "$mode" = valid ]; then ! grep -q 'root selection error' "$dir/owned.err"; else grep -q 'root selection error' "$dir/owned.err"; fi
    env -i PATH="$PATH" HOME="$HOME" SSL_CERT_FILE="$input" "$rustclient" "$port" >"$dir/rust.json"
    python3 rattle-port/tls_finding_compare.py "$dir/owned.out" "$dir/rust.json" "$status" "$code"
    wait "$pid"; pid=
done
dir="$tmp/store-error"; mkdir "$dir"
env -i PATH="$PATH" "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
pid=$!
i=0; while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
[ -s "$dir/port" ] && [ -s "$dir/ca.pem" ] || exit 1
cat "$dir/ca.pem" > "$dir/mixed.pem"
printf '%s\n' '-----BEGIN CERTIFICATE-----' '/w==' '-----END CERTIFICATE-----' >> "$dir/mixed.pem"
if env -i PATH="$PATH" HOME="$HOME" SSL_CERT_FILE="$dir/mixed.pem" "$tmp/owned" "$(cat "$dir/port")" --unknown-on-selection localhost >"$dir/owned.out" 2>"$dir/owned.err"; then rc=0; else rc=$?; fi
if wait "$pid"; then server_rc=0; else server_rc=$?; fi
pid=
[ "$rc" -eq 5 ] && [ "$server_rc" -ne 0 ] && grep -q 'DER store error' "$dir/owned.err" && ! grep -q 'finding-json:' "$dir/owned.out" || { cat "$dir/owned.out" "$dir/owned.err" "$dir/server.log" >&2; exit 1; }
echo 'unavailable-selection finding checks passed'
