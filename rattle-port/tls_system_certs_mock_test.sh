#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-system-mock.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
cc -dynamiclib rattle-port/tls_system_certs_mock.c -o "$tmp/mock.dylib"
python3 - "$tmp/mock.dylib" "$tmp/probe.rt" <<'PY'
from pathlib import Path
import sys
s = Path("rattle-port/tls_system_certs_probe.rt").read_text()
for old in ("/System/Library/Frameworks/Security.framework/Security", "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"):
    assert s.count(old) == 1
    s = s.replace(old, sys.argv[1])
old = 'fn main() { if let Err(e) = run() { let _ = std::io::stderr().write_all(e.as_bytes()); std::process::exit(1); } }'
new = 'fn main() { let result = run(); let actual = std::fs::read_to_string(std::env::var("EVENT_LOG").unwrap()).unwrap(); let expected = std::fs::read_to_string(std::env::var("EXPECTED_FILE").unwrap()).unwrap(); if actual != expected { std::process::exit(99); } if let Err(e) = result { let _ = std::io::stderr().write_all(e.as_bytes()); std::process::exit(1); } }'
assert s.count(old) == 1
Path(sys.argv[2]).write_text(s.replace(old, new))
PY
rattle-mac build "$tmp/probe.rt" -o "$tmp/probe"
check() {
  : > "$tmp/log"
  printf '%b' "$3" > "$tmp/expected"
  if MODE="$1" EVENT_LOG="$tmp/log" EXPECTED_FILE="$tmp/expected" "$tmp/probe" >"$tmp/out" 2>"$tmp/err"; then status=0; else status=$?; fi
  if [ "$status" != "$2" ]; then echo "$1: status $status, expected $2" >&2; cat "$tmp/err" >&2; exit 1; fi
  cmp "$tmp/log" "$tmp/expected"
  if [ "$2" = 0 ]; then printf '010203\n040506\n' > "$tmp/want"; cmp "$tmp/out" "$tmp/want"; else test ! -s "$tmp/out"; fi
}
check success 0 'data0\ndata1\narray\n'
test ! -s "$tmp/err"
check status 1 'array\n'
grep -q 'system enumeration failed' "$tmp/err"
check nullarray 1 ''
grep -q 'system enumeration failed' "$tmp/err"
check badcount 1 'array\n'
grep -q 'invalid array count' "$tmp/err"
check bigcount 1 'array\n'
grep -q 'invalid array count' "$tmp/err"
check nullcert 1 'data0\narray\n'
grep -q 'null certificate' "$tmp/err"
check nulldata 1 'data0\narray\n'
grep -q 'certificate data unavailable' "$tmp/err"
check badlen 1 'data0\ndata1\narray\n'
grep -q 'invalid DER size' "$tmp/err"
check biglen 1 'data0\ndata1\narray\n'
grep -q 'invalid DER size' "$tmp/err"
check nullbytes 1 'data0\ndata1\narray\n'
grep -q 'null DER bytes' "$tmp/err"
mv "$tmp/mock.dylib" "$tmp/available.dylib"
check unavailable 1 ''
grep -q 'framework unavailable' "$tmp/err"
for sym in CFRelease SecTrustSettingsCopyCertificates CFArrayGetCount CFArrayGetValueAtIndex SecCertificateCopyData CFDataGetLength CFDataGetBytePtr; do
  cc -dynamiclib rattle-port/tls_system_certs_mock.c -Wl,-unexported_symbol,_$sym -o "$tmp/mock.dylib"
  check missing 1 ''
  grep -q 'missing system symbol' "$tmp/err"
done
echo "system certificate mock cleanup passed"
