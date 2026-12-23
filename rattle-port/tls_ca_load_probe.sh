#!/bin/sh
# Local-only characterization; neither fixture makes a connection.
set -eu
unset OPENSSL_CONF OPENSSL_MODULES
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
/opt/homebrew/bin/rattle-mac build rattle-port/tls_ca_load_fixture.rt -o "$tmp/load"
cargo build --offline --quiet --manifest-path rattle-port/rust-fixture/Cargo.toml --bin tls-ca-reference 2>"$tmp/build.log" || { cat "$tmp/build.log"; exit 1; }
ref=rattle-port/rust-fixture/target/debug/tls-ca-reference
/opt/homebrew/opt/openssl/bin/openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$tmp/key" -out "$tmp/good" -days 2 -subj /CN=local-test-CA -addext basicConstraints=critical,CA:TRUE >"$tmp/gen.log" 2>&1 || { cat "$tmp/gen.log"; exit 1; }
: > "$tmp/empty"
printf '%s\n' '-----BEGIN CERTIFICATE-----' '!!!!' '-----END CERTIFICATE-----' > "$tmp/bad-pem"
printf '%s\n' '-----BEGIN CERTIFICATE-----' 'AQID' '-----END CERTIFICATE-----' > "$tmp/bad-der"
cat "$tmp/good" "$tmp/good" > "$tmp/duplicate"
cat "$tmp/good" "$tmp/bad-pem" > "$tmp/good-bad-pem"
cat "$tmp/bad-pem" "$tmp/good" > "$tmp/bad-pem-good"
cat "$tmp/good" "$tmp/bad-der" > "$tmp/good-bad-der"
cat "$tmp/bad-der" "$tmp/good" > "$tmp/bad-der-good"
cat "$tmp/key" "$tmp/good" > "$tmp/key-good"
probe() {
    label=$1; file=$2; expected_o=$3; expected_r=$4
    if "$tmp/load" "$file" >"$tmp/o.out" 2>"$tmp/o.err"; then o=loaded; else rc=$?; [ "$rc" -eq 1 ] || { echo "$label: OpenSSL fixture failed $rc"; cat "$tmp/o.err"; exit 1; }; o=rejected; fi
    if "$ref" "$file" >"$tmp/r.out" 2>"$tmp/r.err"; then r=loaded; else rc=$?; [ "$rc" -eq 1 ] || { echo "$label: Rust fixture failed $rc"; cat "$tmp/r.err"; exit 1; }; r=rejected; fi
    [ "$(cat "$tmp/o.out")" = "$o" ] && [ "$(cat "$tmp/r.out")" = "$r" ] || { echo "$label: unexpected output"; exit 1; }
    echo "$label OpenSSL=$o Rust=$r"
    [ "$expected_o" = '?' ] || [ "$o" = "$expected_o" ] || exit 1
    [ "$expected_r" = '?' ] || [ "$r" = "$expected_r" ] || exit 1
}
probe missing "$tmp/missing" rejected rejected
probe empty "$tmp/empty" rejected rejected
probe bad-pem "$tmp/bad-pem" rejected rejected
probe bad-der "$tmp/bad-der" rejected rejected
probe good "$tmp/good" loaded loaded
probe duplicate "$tmp/duplicate" loaded loaded
probe good-bad-pem "$tmp/good-bad-pem" rejected rejected
probe bad-pem-good "$tmp/bad-pem-good" rejected rejected
probe good-bad-der "$tmp/good-bad-der" rejected rejected
probe bad-der-good "$tmp/bad-der-good" rejected rejected
probe key-good "$tmp/key-good" loaded loaded
