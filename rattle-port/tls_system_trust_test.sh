#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-system-trust.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/tls_system_trust_probe.rt -o "$tmp/rt"
cc rattle-port/tls_system_trust_reference.c -framework Security -framework CoreFoundation -o "$tmp/ref"
"$tmp/rt" > "$tmp/rt.raw"
"$tmp/ref" > "$tmp/ref.raw"
LC_ALL=C sort "$tmp/rt.raw" > "$tmp/rt.sorted"
LC_ALL=C sort "$tmp/ref.raw" > "$tmp/ref.sorted"
test -s "$tmp/rt.sorted"
cmp "$tmp/rt.sorted" "$tmp/ref.sorted"
sed '1d' "$tmp/ref.sorted" > "$tmp/dropped"
if cmp -s "$tmp/rt.sorted" "$tmp/dropped"; then echo "negative control failed" >&2; exit 1; fi
echo "system trust diagnostic comparison passed"
