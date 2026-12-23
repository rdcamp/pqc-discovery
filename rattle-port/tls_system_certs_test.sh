set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-system-certs.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
rattle-mac build rattle-port/tls_system_certs_probe.rt -o "$tmp/rt"
cc -Wno-deprecated-declarations rattle-port/tls_system_certs_reference.c -framework Security -framework CoreFoundation -o "$tmp/ref"
"$tmp/rt" > "$tmp/rt.txt"
"$tmp/ref" > "$tmp/ref.raw"
LC_ALL=C sort "$tmp/ref.raw" > "$tmp/ref.txt"
test -s "$tmp/rt.txt"
cmp "$tmp/rt.txt" "$tmp/ref.txt"
tail -n +2 "$tmp/ref.txt" > "$tmp/negative.txt"
if cmp -s "$tmp/rt.txt" "$tmp/negative.txt"; then echo "negative control failed" >&2; exit 1; fi
echo "system-domain DER comparison passed"
