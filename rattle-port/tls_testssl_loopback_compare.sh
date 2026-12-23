#!/bin/sh
# Local-only, narrow certificate comparison; not a performance benchmark.
set -eu
ossl=${OPENSSL_BIN:-/opt/homebrew/opt/openssl/bin/openssl}
for cmd in "$ossl" rattle-mac testssl.sh python3 lsof; do command -v "$cmd" >/dev/null || { echo "missing required command: $cmd" >&2; exit 1; }; done
tmp=$(mktemp -d)
tmp=$(cd "$tmp" && pwd -P)
pid=
cleanup() { if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi; rm -rf "$tmp"; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$ossl" req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost -addext 'subjectAltName=DNS:localhost' -keyout "$tmp/key.pem" -out "$tmp/ca.pem" >"$tmp/req.log" 2>&1
"$ossl" verify -CAfile "$tmp/ca.pem" -verify_hostname localhost "$tmp/ca.pem" >/dev/null
if "$ossl" verify -CAfile "$tmp/ca.pem" -verify_ip 127.0.0.1 "$tmp/ca.pem" >/dev/null 2>&1; then echo "fixture unexpectedly matches IP" >&2; exit 1; fi
rattle-mac build rattle-port/pqc.rt -o "$tmp/pqc"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
"$ossl" s_server -accept "127.0.0.1:$port" -cert "$tmp/ca.pem" -key "$tmp/key.pem" -www -quiet >"$tmp/server.log" 2>&1 &
pid=$!
i=0
while ! lsof -nP -a -p "$pid" -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; do i=$((i+1)); if [ "$i" -ge 100 ]; then cat "$tmp/server.log" >&2; exit 1; fi; sleep 0.05; done
env -i PATH="$PATH" SSL_CERT_FILE="$tmp/ca.pem" "$tmp/pqc" --tls="localhost:$port" --format=json >"$tmp/rattle-match.json"
env -i PATH="$PATH" SSL_CERT_FILE="$tmp/ca.pem" "$tmp/pqc" --tls="127.0.0.1:$port" --format=json >"$tmp/rattle-mismatch.json"
testssl.sh -S --add-ca "$tmp/ca.pem" --jsonfile "$tmp/testssl-match.json" --ip 127.0.0.1 "localhost:$port" >"$tmp/testssl-match.log" 2>&1 || { cat "$tmp/testssl-match.log" >&2; exit 1; }
testssl.sh -S --add-ca "$tmp/ca.pem" --jsonfile "$tmp/testssl-mismatch.json" "127.0.0.1:$port" >"$tmp/testssl-mismatch.log" 2>&1 || { cat "$tmp/testssl-mismatch.log" >&2; exit 1; }
kill "$pid"; wait "$pid" 2>/dev/null || true; pid=
"$ossl" req -new -key "$tmp/key.pem" -subj /CN=localhost -addext subjectAltName=DNS:localhost -out "$tmp/expired.req" >/dev/null 2>&1
touch "$tmp/index"; echo 01 > "$tmp/serial"
printf '[ca]\ndefault_ca=CA_default\n[CA_default]\ndatabase=%s/index\nnew_certs_dir=%s\nserial=%s/serial\nprivate_key=%s/key.pem\ndefault_md=sha256\npolicy=policy\ncopy_extensions=copy\n[policy]\ncommonName=supplied\n' "$tmp" "$tmp" "$tmp" "$tmp" > "$tmp/ca.cnf"
"$ossl" ca -selfsign -config "$tmp/ca.cnf" -in "$tmp/expired.req" -keyfile "$tmp/key.pem" -startdate 20200101000000Z -enddate 20210101000000Z -batch -notext -out "$tmp/expired.pem" >"$tmp/ca.log" 2>&1 || { cat "$tmp/ca.log" >&2; exit 1; }
if "$ossl" verify -CAfile "$tmp/expired.pem" -verify_hostname localhost "$tmp/expired.pem" >"$tmp/verify-expired.log" 2>&1; then echo "expired fixture unexpectedly verified" >&2; exit 1; fi
grep -q 'error 10 at 0 depth lookup: certificate has expired' "$tmp/verify-expired.log" || { cat "$tmp/verify-expired.log" >&2; exit 1; }
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
"$ossl" s_server -accept "127.0.0.1:$port" -cert "$tmp/expired.pem" -key "$tmp/key.pem" -www -quiet >"$tmp/server-expired.log" 2>&1 &
pid=$!
i=0
while ! lsof -nP -a -p "$pid" -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; do i=$((i+1)); if [ "$i" -ge 100 ]; then cat "$tmp/server-expired.log" >&2; exit 1; fi; sleep 0.1; done
env -i PATH="$PATH" SSL_CERT_FILE="$tmp/expired.pem" "$tmp/pqc" --tls "localhost:$port" --format=json >"$tmp/rattle-expired.json"
testssl.sh -S --add-ca "$tmp/expired.pem" --jsonfile "$tmp/testssl-expired.json" --ip 127.0.0.1 "localhost:$port" >"$tmp/testssl-expired.log" 2>&1 || { cat "$tmp/testssl-expired.log" >&2; exit 1; }
python3 -I - "$tmp" <<'PY'
import json
import pathlib
import sys
root = pathlib.Path(sys.argv[1])
for case, trust, hostname_severity in (("match", "trusted", "OK"), ("mismatch", "untrusted", "HIGH")):
    rattle = json.loads((root / f"rattle-{case}.json").read_text())["findings"]
    findings = [f for f in rattle if f.get("probe") in ("tls", "tls_hybrid")]
    assert len(findings) == 2 and {f["probe"] for f in findings} == {"tls", "tls_hybrid"}, (case, findings)
    for f in findings:
        ev = f["evidence"]
        assert f["status"] == "observed" and ev["certificate_trust"] == trust, (case, f)
        assert ev["certificate_public_key_algorithm"] == "RSA", (case, ev)
        assert ev["certificate_signature_algorithm"] == "SHA-256 with RSA", (case, ev)
    records = json.loads((root / f"testssl-{case}.json").read_text())
    def one(name):
        hits = [r for r in records if r.get("id") == name]
        assert len(hits) == 1, (case, name, hits)
        return hits[0]
    assert one("cert_trust")["severity"] == hostname_severity, (case, one("cert_trust"))
    assert one("cert_chain_of_trust")["severity"] == "OK", (case, one("cert_chain_of_trust"))
    assert one("cert_keySize")["finding"].startswith("RSA 2048 bits"), (case, one("cert_keySize"))
    assert one("cert_signatureAlgorithm")["finding"].replace("-", "") == "SHA256 with RSA", (case, one("cert_signatureAlgorithm"))
    print(f"{case}: Rattle {trust}; testssl hostname {hostname_severity}, chain OK; RSA/SHA256 agree")
rattle = json.loads((root / "rattle-expired.json").read_text())["findings"]
findings = [f for f in rattle if f.get("probe") in ("tls", "tls_hybrid")]
assert len(findings) == 2 and {f["probe"] for f in findings} == {"tls", "tls_hybrid"}, findings
assert all(f["status"] == "observed" and f["evidence"]["certificate_trust"] == "untrusted" and f["evidence"]["certificate_trust_detail"] == "OpenSSL verification result: 10" for f in findings), findings
assert all(f["evidence"]["certificate_not_after_rfc3339"] == "2021-01-01T00:00:00Z" for f in findings), findings
records = json.loads((root / "testssl-expired.json").read_text())
assert one("cert_trust")["severity"] == "OK", one("cert_trust")
assert one("cert_chain_of_trust")["severity"] == "CRITICAL" and "expired" in one("cert_chain_of_trust")["finding"].lower(), one("cert_chain_of_trust")
assert one("cert_expirationStatus")["severity"] == "CRITICAL" and one("cert_expirationStatus")["finding"].lower() == "expired", one("cert_expirationStatus")
assert one("cert_notAfter")["finding"].startswith("2021-01-01"), one("cert_notAfter")
print("expired: Rattle untrusted; testssl hostname OK, chain expired; not-after agrees")
PY
