#!/bin/sh
set -eu
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-trust-mock.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
cc -dynamiclib rattle-port/tls_system_trust_mock.c -framework CoreFoundation -o "$tmp/mock.dylib"
python3 - "$tmp/mock.dylib" "$tmp/probe.rt" <<'PY'
from pathlib import Path
import sys
s = Path("rattle-port/tls_system_trust_probe.rt").read_text()
old = "/System/Library/Frameworks/Security.framework/Security"
assert s.count(old) == 1
Path(sys.argv[2]).write_text(s.replace(old, sys.argv[1]))
PY
rattle-mac build "$tmp/probe.rt" -o "$tmp/probe"
check() {
  MODE="$1" "$tmp/probe" > "$tmp/out" 2> "$tmp/err"
  printf '010203\t%s\n' "$2" > "$tmp/want"
  cmp "$tmp/out" "$tmp/want"
  test ! -s "$tmp/err"
}
error() {
  if MODE="$1" "$tmp/probe" > "$tmp/out" 2> "$tmp/err"; then echo "$1 unexpectedly succeeded" >&2; exit 1; fi
  test ! -s "$tmp/out"
  grep -q "$2" "$tmp/err"
}
check empty v0
check default v1
check ssl3 v3
check nonssl v0
check invalid v0
check ordering v2
check status e-42
error nullarray 'invalid settings array'
error badarray 'invalid settings array'
error wrongitem 'invalid settings dictionary'
error wrongpolicy 'invalid policy name type'
error wrongresult 'invalid result number'
echo "synthetic trust settings passed"
