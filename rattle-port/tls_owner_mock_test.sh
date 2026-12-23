#!/bin/sh
# Local test double only; it does not perform TLS or contact a network.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_owner_mock_fixture.rt -o "$tmp/fixture"
cc -dynamiclib rattle-port/tls_owner_mock.c -o "$tmp/full.dylib"
grep -v '^void \*SSL_new' rattle-port/tls_owner_mock.c > "$tmp/missing.c"
cc -dynamiclib "$tmp/missing.c" -o "$tmp/missing.dylib"
check() {
    mode=$1
    library=$2
    expected=$3
    log="$tmp/$mode.log"
    : > "$log"
    PQC_OWNER_LOG="$log" PQC_OWNER_FAIL="$mode" "$tmp/fixture" "$library" "$mode" "$log" "$expected"
    actual=$(cat "$log")
    if [ "$actual" != "$expected" ]; then
        echo "$mode: expected $expected, got $actual" >&2
        exit 1
    fi
    echo "$mode: $actual"
}
check success "$tmp/full.dylib" MCSscD
check early "$tmp/full.dylib" MCcD
check method "$tmp/full.dylib" MD
check ctx "$tmp/full.dylib" MCD
check ssl "$tmp/full.dylib" MCScD
check ssl_once "$tmp/full.dylib" MCSSscD
check missing "$tmp/missing.dylib" D
for symbol in TLS_client_method SSL_CTX_new SSL_CTX_free SSL_free; do
    grep -v -F "$symbol(" rattle-port/tls_owner_mock.c > "$tmp/missing.c"
    cc -dynamiclib "$tmp/missing.c" -o "$tmp/missing-$symbol.dylib"
    echo "missing symbol: $symbol"
    check missing "$tmp/missing-$symbol.dylib" D
done
