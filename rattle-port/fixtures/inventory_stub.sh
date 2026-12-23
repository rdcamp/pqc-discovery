#!/bin/sh
if [ "${PQC_FIXTURE_MODE:-}" = "fail" ]; then
  printf 'fixture failure\n' >&2
  exit 7
fi
case "$1" in
  -V) printf 'fixture ssh\n' >&2 ;;
  version) printf 'fixture openssl\n' ;;
  -T) printf 'kexalgorithms fixture-kex\nciphers fixture-cipher\n' ;;
  *) exit 2 ;;
esac
