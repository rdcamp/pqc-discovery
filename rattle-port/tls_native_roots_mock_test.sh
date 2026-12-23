#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-roots-mock.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
cc -dynamiclib rattle-port/tls_native_roots_mock.c -framework CoreFoundation -o "$tmp/mock.dylib"
python3 - "$tmp/mock.dylib" "$tmp/tls_native_roots_mac.rt" <<'PY'
from pathlib import Path
import sys
s = Path("rattle-port/tls_native_roots_mac.rt").read_text()
old = "/System/Library/Frameworks/Security.framework/Security"
assert s.count(old) == 1
Path(sys.argv[2]).write_text(s.replace(old, sys.argv[1]))
PY
cp rattle-port/tls_native_roots_probe.rt "$tmp/probe.rt"
rattle-mac build "$tmp/probe.rt" -o "$tmp/probe"
check() {
    mode=$1; expected=$2; shift 2
    MODE="$mode" "$tmp/probe" > "$tmp/out" 2> "$tmp/err"
    if [ "$#" -eq 0 ]; then : > "$tmp/want"; else printf '%s\n' "$@" > "$tmp/want"; fi
    cmp "$tmp/out" "$tmp/want"
    grep -qx "errors=$expected" "$tmp/err"
}
error() {
    if MODE="$1" "$tmp/probe" > "$tmp/out" 2> "$tmp/err"; then echo "$1 unexpectedly succeeded" >&2; exit 1; fi
    test ! -s "$tmp/out"
    grep -q "$2" "$tmp/err"
}
check baseline 1 62 64 65 66
check enum_error 1 61 64 65 66
check no_trust 0 61 64 65 66
check empty 0
error null 'invalid enumeration array'
error enum_badtype 'invalid enumeration array'
error wrongtype 'invalid settings array'
echo 'synthetic native roots passed'
