#!/bin/sh
unset PQC_FIXTURE_GROUP
# Loopback-only trust diagnostics. The inventory callback must never authenticate peers.
set -eu
unset PQC_FIXTURE_BAD_SIGNATURE
cargo build --offline --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-loopback-server --bin tls-identity-client
tmp=$(mktemp -d)
pid=
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -rf "$tmp"
}
trap cleanup EXIT HUP INT TERM
rattle-mac build rattle-port/tls_inventory_fixture.rt -o "$tmp/inventory"
server=rattle-port/rust-fixture/target/debug/tls-loopback-server
rustclient=rattle-port/rust-fixture/target/debug/tls-identity-client
run_case() {
    label=$1; mode=$2; host=$3; anchor=$4; code=$5; rust_expected=$6
    dir="$tmp/$label"; mkdir "$dir"
    (
        unset PQC_FIXTURE_DN PQC_FIXTURE_IDENTITY_MODE PQC_FIXTURE_IP_SAN PQC_FIXTURE_NOT_AFTER PQC_FIXTURE_SEND_CHAIN PQC_FIXTURE_STALL_MS PQC_FIXTURE_TRICKLE_MS
        export PQC_FIXTURE_TWO_CLIENTS=1
        case "$mode" in
            chain) export PQC_FIXTURE_DN=chain PQC_FIXTURE_SEND_CHAIN=1 ;;
            expired) export PQC_FIXTURE_NOT_AFTER=1577836800 ;;
            default) ;;
            *) exit 1 ;;
        esac
        exec "$server" "$dir/ca.pem"
    ) >"$dir/port" 2>"$dir/server.log" &
    pid=$!
    i=0; while [ ! -s "$dir/port" ] && [ "$i" -lt 100 ]; do sleep 0.05; i=$((i+1)); done
    [ -s "$dir/port" ] && [ -s "$dir/ca.pem" ] || { cat "$dir/server.log"; exit 1; }
    port=$(cat "$dir/port")
    if [ "$anchor" = self ]; then anchor="$dir/ca.pem"; fi
    out=$("$tmp/inventory" "$port" "$anchor" "$host") || { echo "$label inventory handshake failed"; exit 1; }
    [ "$out" = "fixture handshake complete; verify_error=$code" ] || { echo "$label unexpected: $out"; exit 1; }
    if "$rustclient" "$port" "$anchor" "$host" >"$dir/rust.out" 2>"$dir/rust.err"; then
        [ "$rust_expected" = success ] || { echo "$label unexpectedly trusted by Rust"; exit 1; }
    else
        [ "$rust_expected" != success ] && grep -q InvalidCertificate "$dir/rust.err" && grep -q "$rust_expected" "$dir/rust.err" || { echo "$label unexpected Rust result"; cat "$dir/rust.err"; exit 1; }
    fi
    wait "$pid" || { cat "$dir/server.log"; exit 1; }; pid=
    echo "$label: OpenSSL verify_error=$code; Rust=$rust_expected"
}
run_case trusted default localhost self 0 success
run_case wrong-host default wrong.example self 62 NotValidForName
run_case expired expired localhost self 10 Expired
run_case chain chain localhost self 0 success
run_case wrong-anchor-same-name default localhost "$tmp/trusted/ca.pem" 18 BadSignature
run_case unknown-root default localhost "$tmp/chain/ca.pem" 18 UnknownIssuer
echo "loopback trust diagnostics passed"
