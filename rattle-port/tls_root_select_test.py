import os
import pathlib
import subprocess
import sys
import tempfile

selector, native = sys.argv[1:]
def run(exe, file=None, dirs=None):
    env = os.environ.copy()
    env.pop("SSL_CERT_FILE", None)
    env.pop("SSL_CERT_DIR", None)
    if file is not None: env["SSL_CERT_FILE"] = str(file)
    if dirs is not None: env["SSL_CERT_DIR"] = str(dirs)
    return subprocess.run([exe], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)

baseline = run(native)
assert baseline.returncode == 0 and baseline.stderr.strip() == b"errors=0", (baseline.returncode, baseline.stderr)
expected = baseline.stdout.splitlines()
for dirs in (None, ""):
    got = run(selector, dirs=dirs)
    assert got.returncode == 0 and got.stderr == b"", (got.returncode, got.stderr)
    assert got.stdout.splitlines() == [b"errors=0"] + expected

def pem(value):
    return b"-----BEGIN CERTIFICATE-----\n" + value + b"\n-----END CERTIFICATE-----\n"
with tempfile.TemporaryDirectory(prefix="pqc-root-select-test-") as tmp:
    root = pathlib.Path(os.path.realpath(tmp))
    file = root / "file.pem"
    file.write_bytes(pem(b"AA==") + pem(b"AQ=="))
    directory = root / "dir"
    directory.mkdir()
    (directory / "a").write_bytes(pem(b"AQ==") + pem(b"Ag=="))
    got = run(selector, file=file, dirs=directory)
    assert got.returncode == 0 and got.stderr == b"", (got.returncode, got.stderr)
    assert got.stdout.splitlines() == [b"errors=0", b"00", b"01", b"02"]
    empty = root / "empty"
    empty.write_bytes(b"")
    got = run(selector, file=empty)
    assert got.returncode == 0 and got.stdout == b"errors=0\n" and got.stderr == b""
    bad = root / "bad"
    bad.write_bytes(pem(b"!!!!"))
    for f, d in ((bad, directory), (root / "missing", None), ("", None)):
        got = run(selector, file=f, dirs=d)
        assert got.returncode != 0 and got.stdout == b"" and b"error=" in got.stderr, (got.returncode, got.stdout, got.stderr)
print("root selection checks passed")
