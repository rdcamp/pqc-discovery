#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d "${TMPDIR:-/tmp}/pqc-dir-module-test.XXXXXXXX")
trap 'rm -f "$tmp/fixture" "$tmp/limits" "$tmp/one/f"; rmdir "$tmp/one" "$tmp/empty" "$tmp" 2>/dev/null || :' EXIT HUP INT TERM
mkdir "$tmp/empty" "$tmp/one"
printf x > "$tmp/one/f"
rattle-mac build rattle-port/tls_dir_read_module_fixture.rt -o "$tmp/fixture"
python3 rattle-port/tls_dir_read_test.py "$tmp/fixture"
rattle-mac build rattle-port/tls_dir_read_module_limits_test.rt -o "$tmp/limits"
"$tmp/limits" "$(realpath "$tmp/empty")" "$(realpath "$tmp/one")"
