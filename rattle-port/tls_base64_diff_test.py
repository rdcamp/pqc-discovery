# Offline comparison against rustls-native-certs using one synthetic PEM section.
import os
import random
import subprocess
import sys
import tempfile
from pathlib import Path

fixture, reference = sys.argv[1:]
rng = random.Random(19)
alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
cases = [b"", b"TQ==", b"TQ", b"TWE=", b"TWE", b"TWFu", b"AP8=", b"T", b"TQ=", b"TQ=A", b"TQ==AAAA", b"TW?u"]
cases += [b"AA" + bytes([v]) + b"A" for v in range(256)]
cases += [bytes(rng.choice(alphabet) for _ in range(rng.randrange(0, 30))) for _ in range(200)]
with tempfile.TemporaryDirectory() as tmp:
    raw = Path(tmp) / "raw"
    pem = Path(tmp) / "cert.pem"
    env = os.environ.copy()
    env.pop("SSL_CERT_DIR", None)
    env["SSL_CERT_FILE"] = str(pem)
    for index, payload in enumerate(cases):
        raw.write_bytes(payload)
        pem.write_bytes(b"-----BEGIN CERTIFICATE-----\n" + payload + b"\n-----END CERTIFICATE-----\n")
        got = subprocess.run([fixture, str(raw)], check=True, capture_output=True, text=True).stdout.rstrip("\n")
        ref = subprocess.run([reference], env=env, check=True, capture_output=True, text=True)
        if ref.stderr.strip() == "errors=0":
            lines = ref.stdout.splitlines()
            assert len(lines) == 1, (index, payload, ref.stdout, ref.stderr)
            expected = "ok:" + lines[0]
        else:
            expected = "err"
        assert got == expected, (index, payload, got, expected, ref.stderr)
print("base64 comparison passed:", len(cases), "cases")
