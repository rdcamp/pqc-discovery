#!/bin/sh
# Local test double only; no TLS or network.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_der_store_mock_fixture.rt -o "$tmp/fixture"
cc -dynamiclib rattle-port/tls_der_store_mock.c -o "$tmp/full.dylib"
check() {
  fail=$1
  mode=$2
  library=$3
  expected=$4
  events=$5
  log="$tmp/events.log"
  : > "$log"
  PQC_OWNER_LOG="$log" PQC_OWNER_FAIL="$fail" "$tmp/fixture" "$library" "$mode" "$expected" "$log" "$events"
  echo "$fail/$mode: $events"
}
check success two "$tmp/full.dylib" ok MCTPAFPAFcD
check store two "$tmp/full.dylib" 'null certificate store' MCTcD
check parse two "$tmp/full.dylib" 'invalid DER certificate' MCTPcD
check parse_second two "$tmp/full.dylib" 'invalid DER certificate' MCTPAFPcD
check trailing two "$tmp/full.dylib" 'trailing DER data' MCTPFcD
check add two "$tmp/full.dylib" 'certificate store add failed' MCTPAFcD
check success empty_list "$tmp/full.dylib" 'invalid root count' MCcD
check success empty_der "$tmp/full.dylib" 'invalid DER length' MCTcD
check success large "$tmp/full.dylib" 'invalid DER length' MCTcD
check success ssl "$tmp/full.dylib" 'SSL already created' MCSscD
for macro in NO_GET_STORE NO_PARSE NO_ADD NO_FREE; do
  cc -dynamiclib -D"$macro" rattle-port/tls_der_store_mock.c -o "$tmp/$macro.dylib"
  check success two "$tmp/$macro.dylib" 'missing store symbol' MCcD
done
