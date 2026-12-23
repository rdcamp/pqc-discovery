#!/bin/sh
# Local diagnostics only; the OpenSSL callback is not authentication.
set -eu
raw=$(mktemp -d "${TMPDIR:-/tmp}/pqc-env-finding.XXXXXXXX")
tmp=$(cd "$raw" && pwd -P)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$raw"; }
trap cleanup EXIT HUP INT TERM
cargo build --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server --bin tls-inventory-env-client
rattle-mac build rattle-port/tls_owned_finding_fixture.rt -o "$tmp/owned"
server=rattle-port/rust-fixture/target/debug/tls-loopback-server
rustclient=rattle-port/rust-fixture/target/debug/tls-inventory-env-client
openssl=/opt/homebrew/opt/openssl@4/bin/openssl
"$openssl" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/wrong.key" -out "$tmp/wrong.pem" -subj /CN=Other -days 1 >/dev/null 2>&1
run_client() {
    case "$mode" in
        file) env -i PATH="$PATH" HOME="$HOME" SSL_CERT_FILE="$dir/ca.pem" "$@" ;;
        dir) env -i PATH="$PATH" HOME="$HOME" SSL_CERT_DIR="$dir/roots" "$@" ;;
        combined) env -i PATH="$PATH" HOME="$HOME" SSL_CERT_FILE="$tmp/wrong.pem" SSL_CERT_DIR="$dir/roots" "$@" ;;
        wrong) env -i PATH="$PATH" HOME="$HOME" SSL_CERT_FILE="$tmp/wrong.pem" "$@" ;;
        native) env -i PATH="$PATH" HOME="$HOME" "$@" ;;
    esac
}
for mode in file dir combined wrong native; do
    dir="$tmp/$mode"; mkdir "$dir"
    env -i PATH="$PATH" PQC_FIXTURE_TWO_CLIENTS=1 "$server" "$dir/ca.pem" >"$dir/port" 2>"$dir/server.log" &
    pid=$!
    i=0
    while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ] || { cat "$dir/server.log" >&2; exit 1; }
    if [ "$mode" = dir ] || [ "$mode" = combined ]; then mkdir "$dir/roots"; cp "$dir/ca.pem" "$dir/roots/ca.pem"; fi
    case "$mode" in file|dir|combined) status=trusted; code=0 ;; *) status=untrusted; code=18 ;; esac
    port=$(cat "$dir/port")
    if ! run_client "$tmp/owned" "$port" --selected localhost >"$dir/owned.out" 2>"$dir/owned.err"; then cat "$dir/owned.err" >&2; exit 1; fi
    if ! run_client "$rustclient" "$port" >"$dir/rust.json"; then cat "$dir/server.log" >&2; exit 1; fi
    python3 rattle-port/tls_finding_compare.py "$dir/owned.out" "$dir/rust.json" "$status" "$code"
    wait "$pid"
    pid=
done
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); d["evidence"]["certificate_subject"]="altered"; json.dump(d,open(sys.argv[2],"w"))' "$tmp/file/rust.json" "$tmp/bad.json"
if python3 rattle-port/tls_finding_compare.py "$tmp/file/owned.out" "$tmp/bad.json" trusted 0 >/dev/null 2>&1; then echo 'negative control failed' >&2; exit 1; fi
echo 'environment finding comparisons passed'
