#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-flags.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_open_flags_fixture.rt -o "$tmp/rattle"
rustc --crate-name tls_open_flags rattle-port/tls_open_flags_fixture.rt -o "$tmp/rust"
printf 'test\n' > "$tmp/file"
ln -s file "$tmp/link"
rattle=$("$tmp/rattle" "$tmp/link")
rust=$("$tmp/rust" "$tmp/link")
printf 'Rattle=%s Rust=%s\n' "$rattle" "$rust"
test "$rust" = rejected && test "$rattle" = "$rust"
