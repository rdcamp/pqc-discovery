# Offline synthetic PEM framing comparison; not a trust or DER test.
import os, random, subprocess, sys, tempfile
from pathlib import Path
fixture, reference = sys.argv[1:]
def block(label, payload=b"TQ==", nl=b"\n"):
    return b"-----BEGIN " + label + b"-----" + nl + payload + nl + b"-----END " + label + b"-----" + nl
good = block(b"CERTIFICATE")
other = block(b"CERTIFICATE", b"TWE=")
bad = block(b"CERTIFICATE", b"!bad")
unknown = block(b"NOT A CERT", b"!bad")
known = block(b"PUBLIC KEY", b"!bad")
pieces = [good, other, bad, unknown, known, b"noise\n", b"\n",
    b"-----BEGIN CERTIFICATE----\n", b"-----BEGIN CERTIFICATE-----\nTQ==\n",
    b"-----END CERTIFICATE-----\n", block(b"CERTIFICATE", b"TQ", b"\r\n"),
    block(b"PRIVATE KEY", b"AA=="), block(b"X509 CRL", b"!"), b"\xff\n"]
cases = [b"", good, good + good + other, bad + good, known + good,
    unknown + good, good.rstrip(b"\n"), b" " + good, pieces[8], pieces[7] + good,
    b"-----BEGIN CERTIFICATE-----\nTQ\n-----BEGIN CERTIFICATE-----\nTQ==\n-----END CERTIFICATE-----\n"]
rng = random.Random(31)
cases += [b"".join(rng.choice(pieces) for _ in range(rng.randrange(1, 8))) for _ in range(300)]
with tempfile.TemporaryDirectory() as d:
    path = Path(d) / "input.pem"
    env = os.environ.copy()
    env.pop("SSL_CERT_DIR", None)
    env["SSL_CERT_FILE"] = str(path)
    for i, data in enumerate(cases):
        path.write_bytes(data)
        a = subprocess.run([fixture, str(path)], capture_output=True, check=True)
        b = subprocess.run([reference], env=env, capture_output=True, check=True)
        assert (a.stdout, a.stderr) == (b.stdout, b.stderr), (i, data, a.stdout, a.stderr, b.stdout, b.stderr)
print("PEM framing comparison passed:", len(cases), "cases")
with tempfile.TemporaryDirectory() as d:
    path = Path(d) / "bounded.pem"
    path.write_bytes(b"A" * 16777216)
    a = subprocess.run([fixture, str(path)], capture_output=True)
    assert (a.returncode, a.stdout, a.stderr) == (0, b"", b"errors=0\n")
    with path.open("ab") as f:
        f.write(b"A")
    a = subprocess.run([fixture, str(path)], capture_output=True)
    assert a.returncode == 3 and a.stdout == b"", (a.returncode, a.stdout, a.stderr)
    a = subprocess.run([fixture, str(Path(d) / "missing")], capture_output=True)
    assert a.returncode == 3 and a.stdout == b""
    a = subprocess.run([fixture, d], capture_output=True)
    assert a.returncode == 3 and a.stdout == b""
print("PEM reader boundaries passed")
