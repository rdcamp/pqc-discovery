from pathlib import Path
import sys
client = Path(sys.argv[1]).read_text().splitlines()
server = Path(sys.argv[2]).read_text().splitlines()
def one(lines, prefix):
    found = [line[len(prefix):] for line in lines if line.startswith(prefix)]
    assert len(found) == 1, (prefix, found)
    return found[0]
pairs = [line[len("evidence "):].split("=", 1) for line in client if line.startswith("evidence ")]
evidence = dict(pairs)
assert len(pairs) == len(evidence) == 12
assert f"subject={evidence['certificate_subject']}|issuer={evidence['certificate_issuer']}" == one(server, "fixture names rust: ")
assert f"display={evidence['certificate_not_after']}|rfc={evidence['certificate_not_after_rfc3339']}" == one(server, "fixture validity rust: ")
assert f"public_key_oid={evidence['certificate_public_key_algorithm_oid']} signature_oid={evidence['certificate_signature_algorithm_oid']}" == one(server, "fixture certificate rust: ")
assert evidence["certificate_chain_length"] == one(server, "fixture sent chain length: ")
assert evidence["certificate_public_key_algorithm_oid"] == "1.2.840.10045.2.1"
assert evidence["certificate_signature_algorithm_oid"] == "1.2.840.10045.4.3.3"
assert evidence["certificate_public_key_algorithm"] == "EC public key"
assert evidence["certificate_signature_algorithm"] == "ECDSA with SHA-384"
assert evidence["certificate_public_key_quantum_risk"] == "quantum_vulnerable"
assert evidence["certificate_issuer_signature_quantum_risk"] == "quantum_vulnerable"
assert evidence["leaf_certificate_authentication_quantum_risk"] == "quantum_vulnerable"
