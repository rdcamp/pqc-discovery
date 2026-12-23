#!/bin/sh
# Help/status branches only; one loopback listener checks for unwanted connections.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
rattle-mac build rattle-port/pqc.rt -o "$tmp/pqc"
"$tmp/pqc" --help >"$tmp/help" 2>"$tmp/err"
test ! -s "$tmp/err"
"$tmp/pqc" -h >"$tmp/short" 2>"$tmp/err"
test ! -s "$tmp/err"
cmp "$tmp/help" "$tmp/short"
for token in '--ssh' '--targets' '--nmap-xml' '--local' '--max-targets' '--timeout' '--delay-ms' '--format' '--fail-on' '--ca-file' '--mcp'; do
    grep -Fq -- "$token" "$tmp/help"
done
grep -Fq 'not validated for production' "$tmp/help"
grep -Fq 'not available in this entry point' "$tmp/help"
"$tmp/pqc" --version >"$tmp/version" 2>"$tmp/err"
test ! -s "$tmp/err"
"$tmp/pqc" -V >"$tmp/short-version" 2>"$tmp/err"
test ! -s "$tmp/err"
cmp "$tmp/version" "$tmp/short-version"
grep -Fq incomplete "$tmp/version"
# Prefix validation is syntactic and must not execute local inventory or scans.
"$tmp/pqc" --local --help >"$tmp/prefixed" 2>"$tmp/err"
test ! -s "$tmp/err"
cmp "$tmp/help" "$tmp/prefixed"
"$tmp/pqc" --ssh 127.0.0.1:1 --help >"$tmp/prefixed" 2>"$tmp/err"
test ! -s "$tmp/err"
cmp "$tmp/help" "$tmp/prefixed"
"$tmp/pqc" --help --bogus >"$tmp/prefixed" 2>"$tmp/err"
test ! -s "$tmp/err"
cmp "$tmp/help" "$tmp/prefixed"
"$tmp/pqc" --local --version >"$tmp/prefixed" 2>"$tmp/err"
test ! -s "$tmp/err"
cmp "$tmp/version" "$tmp/prefixed"
for case_name in bogus invalid missing; do
    case "$case_name" in
        bogus) set -- --bogus --help ;;
        invalid) set -- --format bad --help ;;
        missing) set -- --ssh --help ;;
    esac
    if "$tmp/pqc" "$@" >"$tmp/out" 2>"$tmp/err"; then exit 1; else rc=$?; fi
    test "$rc" -eq 2
    test ! -s "$tmp/out"
    test -s "$tmp/err"
done
python3 rattle-port/cli_help_io_test.py "$tmp/pqc"
echo 'help/status cases passed'
