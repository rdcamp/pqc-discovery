#!/bin/sh
# Local diagnostic only: the verification callback continues errors.
set -eu
unset PQC_FIXTURE_BAD_SIGNATURE POC_FIXTURE_ON POC_FIXTURE_GROUP PQC_FIXTURE_GROUP PQC_FIXTURE_IDENTITY_MODE PQC_FIXTURE_IP_SAN PQC_FIXTURE_NOT_AFTER PQC_FIXTURE_SNI PQC_FIXTURE_STALL_MS PQC_FIXTURE_TRICKLE_MS PQC_FIXTURE_TWO_CLIENTS
raw=$(mktemp -d "${TMPDIR:-/tmp}/pqc-ca-store.XXXXXXXX")
tmp=$(cd "$raw" && pwd -P)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$raw"; }
trap cleanup EXIT HUP INT TERM
cargo build --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server
rattle-mac build rattle-port/tls_der_store_loopback_fixture.rt -o "$tmp/client"
openssl=/opt/homebrew/opt/openssl@4/bin/openssl
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/wrong.key" -out "$tmp/wrong.pem" -subj /CN=Other -days 1 >/dev/null 2>&1
printf '%s\n' '-----BEGIN CERTIFICATE-----' '!!!!' '-----END CERTIFICATE-----' > "$tmp/bad.pem"
printf '%s\n' '-----BEGIN CERTIFICATE-----' 'AA==' '-----END CERTIFICATE-----' > "$tmp/invalid-der.pem"
for mode in matching wrong malformed invalid_der mixed; do
    case_dir="$tmp/$mode"; mkdir "$case_dir"
    PQC_FIXTURE_GROUP=X25519MLKEM768 rattle-port/rust-fixture/target/debug/tls-loopback-server "$case_dir/ca.pem" >"$case_dir/port" 2>"$case_dir/server.log" &
    pid=$!
    i=0
    while [ ! -s "$case_dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$case_dir/port" ] && [ -s "$case_dir/ca.pem" ] || { cat "$case_dir/server.log" >&2; exit 1; }
    case "$mode" in
        matching) ca="$case_dir/ca.pem"; override="$tmp/wrong.pem"; expected=0 ;;
        wrong) ca="$tmp/wrong.pem"; override="$case_dir/ca.pem"; expected=18 ;;
        malformed) ca="$tmp/bad.pem"; override="$case_dir/ca.pem"; expected=selection ;;
        invalid_der) ca="$tmp/invalid-der.pem"; override="$case_dir/ca.pem"; expected=store ;;
        mixed) cat "$case_dir/ca.pem" "$tmp/invalid-der.pem" > "$case_dir/mixed.pem"; ca="$case_dir/mixed.pem"; override="$case_dir/ca.pem"; expected=store ;;
    esac
    if env SSL_CERT_FILE="$override" SSL_CERT_DIR= PQC_FIXTURE_CA_FILE="$ca" "$tmp/client" "$(cat "$case_dir/port")" --ca-pem localhost >"$case_dir/client.log" 2>"$case_dir/client.err"; then client_rc=0; else client_rc=$?; fi
    if wait "$pid"; then server_rc=0; else server_rc=$?; fi
    pid=
    case "$expected" in
        selection) [ "$client_rc" -eq 5 ] && [ "$server_rc" -ne 0 ] && grep -q 'root selection error' "$case_dir/client.err" && ! grep -q 'handshake complete' "$case_dir/client.log" ;;
        store) [ "$client_rc" -eq 5 ] && [ "$server_rc" -ne 0 ] && grep -q 'DER store error' "$case_dir/client.err" && ! grep -q 'handshake complete' "$case_dir/client.log" ;;
        *) [ "$client_rc" -eq 0 ] && [ "$server_rc" -eq 0 ] && grep -q "verify_error=$expected" "$case_dir/client.log" ;;
    esac || { cat "$case_dir/client.log" "$case_dir/client.err" "$case_dir/server.log" >&2; exit 1; }
done
echo 'CA input store loopback checks passed'
