# Compare selected loopback evidence, not authentication or general parity.
import json
import re
import sys
from pathlib import Path
owned = Path(sys.argv[1]).read_text()
finding = json.loads(Path(sys.argv[2]).read_text())
expected = finding["evidence"]
required = {
    "certificate_subject", "certificate_issuer", "certificate_not_after",
    "certificate_not_after_rfc3339", "certificate_public_key_quantum_risk",
    "certificate_issuer_signature_quantum_risk", "leaf_certificate_authentication_quantum_risk",
    "certificate_public_key_algorithm", "certificate_public_key_algorithm_oid",
    "certificate_signature_algorithm", "certificate_signature_algorithm_oid",
    "certificate_chain_length",
}
actual = {}
for line in owned.splitlines():
    if line.startswith("evidence "):
        key, value = line[len("evidence "):].split("=", 1)
        if key in actual:
            raise SystemExit(f"duplicate evidence: {key}")
        actual[key] = value
if set(actual) != required:
    raise SystemExit(f"unexpected evidence keys: {set(actual) ^ required}")
metadata = re.search(r"^fixture normalized: protocol=(\S+) cipher=(\S+) group=(\S+)$", owned, re.M)
if not metadata or f"fixture handshake complete; verify_error={sys.argv[4]}" not in owned:
    raise SystemExit(f"missing metadata or verify result:\n{owned}")
if finding["status"] != "observed" or expected.get("certificate_trust") != sys.argv[3]:
    raise SystemExit(f"unexpected Rust finding: {finding}")
actual.update(zip(("protocol", "cipher_suite", "key_exchange"), metadata.groups()))
differences = [(key, value, expected.get(key)) for key, value in actual.items() if expected.get(key) != value]
if differences:
    raise SystemExit(f"evidence differences (key, OpenSSL, Rust): {differences}")
print(f"matched {len(actual)} selected evidence fields for {sys.argv[3]} loopback fixture")
