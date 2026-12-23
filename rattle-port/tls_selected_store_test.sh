#!/bin/sh
# Loopback diagnostic only. The verification callback continues errors.
set -eu
unset PQC_FIXTURE_BAD_SIGNATURE PQC_FIXTURE_CN PQC_FIXTURE_GROUP PQC_FIXTURE_IDENTITY_MODE PQC_FIXTURE_IP_SAN PQC_FIXTURE_NOT_AFTER PQC_FIXTURE_SNI PQC_FIXTURE_STALL_MS PQC_FIXTURE_TRICKLE_MS PQC_FIXTURE_TWO_CLIENTS
raw=$(mktemp -d "${TMPDIR:-/tmp}/pqc-selected-store.XXXXXXXX")
tmp=$(cd "$raw" && pwd -P)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$raw"; }
trap cleanup EXIT HUP INT TERM
cargo build --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server
rattle-mac build rattle-port/tls_der_store_loopback_fixture.rt -o "$tmp/client"
openssl=/opt/homebrew/opt/openssl@4/bin/openssl
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/key.pem" -out "$tmp/wrong.pem" -subj /CN=Other -days 1 >/dev/null 2>&1
printf '%s\n' '-----BEGIN CERTIFICATE-----' '!!!!' '-----END CERTIFICATE-----' > "$tmp/bad.pem"
for mode in file dir wrong native bad; do
    case_dir="$tmp/$mode"; mkdir "$case_dir"
    PQC_FIXTURE_GROUP=X25519MLKEM768 rattle-port/rust-fixture/target/debug/tls-loopback-server "$case_dir/ca.pem" >"$case_dir/port" 2>"$case_dir/server.log" &
    pid=$!
    i=0
    while [ ! -s "$case_dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$case_dir/port" ] && [ -s "$case_dir/ca.pem" ] || { cat "$case_dir/server.log" >&2; exit 1; }
    if [ "$mode" = dir ]; then mkdir "$case_dir/roots"; cp "$case_dir/ca.pem" "$case_dir/roots/a"; fi
    case "$mode" in
        file) set -- SSL_CERT_FILE="$case_dir/ca.pem"; expected=0 ;;
        dir) set -- SSL_CERT_DIR="$case_dir/roots"; expected=0 ;;
        wrong) set -- SSL_CERT_FILE="$tmp/wrong.pem"; expected=18 ;;
        native) set --; expected=18 ;;
        bad) set -- SSL_CERT_FILE="$tmp/bad.pem"; expected=bad ;;
    esac
    if env -u SSL_CERT_FILE -u SSL_CERT_DIR "$@" "$tmp/client" "$(cat "$case_dir/port")" --selected localhost >"$case_dir/client.log" 2>"$case_dir/client.err"; then client_rc=0; else client_rc=$?; fi
    if wait "$pid"; then server_rc=0; else server_rc=$?; fi
    pid=
    if [ "$expected" = bad ]; then
        [ "$client_rc" -eq 5 ] && grep -q 'root selection error' "$case_dir/client.err" && ! grep -q 'handshake complete' "$case_dir/client.log" || { cat "$case_dir/client.err" >&2; exit 1; }
    else
        [ "$client_rc" -eq 0 ] && [ "$server_rc" -eq 0 ] && grep -q "verify_error=$expected" "$case_dir/client.log" || { cat "$case_dir/client.log" "$case_dir/client.err" "$case_dir/server.log" >&2; exit 1; }
    fi
done
echo 'selected store loopback checks passed'
