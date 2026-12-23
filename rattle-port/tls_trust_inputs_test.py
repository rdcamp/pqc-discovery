import os
import pathlib
import subprocess
import sys
import tempfile
exe = sys.argv[1]
def run(ca=None, override=None):
    env = os.environ.copy()
    env.pop("SSL_CERT_FILE", None)
    env.pop("SSL_CERT_DIR", None)
    if override is not None: env["SSL_CERT_FILE"] = str(override)
    args = [exe] if ca is None else [exe, "--ca", str(ca)]
    return subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
def pem(body):
    return b"-----BEGIN CERTIFICATE-----\n" + body + b"\n-----END CERTIFICATE-----\n"
def rejected(ca, override):
    got = run(ca, override)
    assert got.returncode != 0 and got.stdout == b"" and b"error=" in got.stderr, (got.returncode, got.stdout, got.stderr)
with tempfile.TemporaryDirectory(prefix="pqc-trust-inputs-test-") as tmp:
    root = pathlib.Path(os.path.realpath(tmp))
    override = root / "override.pem"
    override.write_bytes(pem(b"Ag=="))
    ca = root / "ca.pem"
    ca.write_bytes(pem(b"AQ==") + pem(b"AA==") + pem(b"AQ=="))
    got = run(override=override)
    assert got.returncode == 0 and got.stdout.splitlines() == [b"errors=0", b"02"]
    for env_file in (override, root / "missing-override"):
        got = run(ca, env_file)
        assert got.returncode == 0 and got.stdout.splitlines() == [b"errors=0", b"01", b"00", b"01"], (got.returncode, got.stdout, got.stderr)
    empty = root / "empty"
    empty.write_bytes(b"")
    bad = root / "bad"
    bad.write_bytes(pem(b"AA==") + pem(b"!!!!"))
    link = root / "link"
    link.symlink_to(ca)
    fifo = root / "fifo"
    os.mkfifo(fifo)
    for path in (empty, bad, link, fifo, root / "missing", root):
        rejected(path, override)
    count = root / "count"
    count.write_bytes(pem(b"AA==") * 4096)
    got = run(count, override)
    assert got.returncode == 0 and got.stdout.count(b"00\n") == 4096, (got.returncode, got.stderr)
    count.write_bytes(pem(b"AA==") * 4097)
    rejected(count, override)
    large = root / "large"
    with large.open("wb") as stream: stream.truncate(16 * 1024 * 1024 + 1)
    rejected(large, override)
print("trust input checks passed")
