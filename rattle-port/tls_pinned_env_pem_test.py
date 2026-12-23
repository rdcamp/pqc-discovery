import os
from pathlib import Path
import subprocess
import sys
import tempfile
fixture, reference = sys.argv[1:3]
def pem(*values):
    return b"".join(b"-----BEGIN CERTIFICATE-----\n" + v + b"\n-----END CERTIFICATE-----\n" for v in values)
def run(exe, file=None, dirs=None):
    env = os.environ.copy()
    env.pop("SSL_CERT_FILE", None)
    env.pop("SSL_CERT_DIR", None)
    if file is not None: env["SSL_CERT_FILE"] = str(file)
    if dirs is not None: env["SSL_CERT_DIR"] = str(dirs)
    return subprocess.run([exe], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=30)
def match(file=None, dirs=None):
    got, expected = run(fixture, file, dirs), run(reference, file, dirs)
    assert got.stderr.strip() == expected.stderr.strip() == b"errors=0", (got.stderr, expected.stderr)
    assert got.stdout == expected.stdout, (got.stdout, expected.stdout)
def reject(file=None, dirs=None, detail=b"error="):
    got = run(fixture, file, dirs)
    assert got.stdout == b"" and detail in got.stderr, (got.stdout, got.stderr)
with tempfile.TemporaryDirectory(prefix="pqc-pinned-env-test-") as temp:
    root = Path(os.path.realpath(temp))
    file = root / "file"
    file.write_bytes(pem(b"AQ=="))
    d1, d2, empty = root / "d1", root / "d2", root / "empty"
    for d in (d1, d2, empty): d.mkdir()
    (d1 / "a").write_bytes(pem(b"Ag==", b"AQ=="))
    (d2 / "b").write_bytes(pem(b"Aw=="))
    both = str(d1) + os.pathsep + str(d2)
    match(file, None)
    match(None, both)
    match(file, both)
    match(None, empty)
    assert run(fixture, file, both).stdout == b"01\n02\n03\n"
    reject(detail=b"no override")
    bad = root / "bad"
    bad.mkdir()
    (bad / "x").write_bytes(pem(b"!!!!"))
    reject(file, bad, b"PEM parse error")
    link = root / "link"
    link.symlink_to(file)
    reject(link)
    dirlink = root / "dirlink"
    dirlink.symlink_to(d1, target_is_directory=True)
    reject(None, dirlink)
    childlink = root / "childlink"
    childlink.mkdir()
    (childlink / "link").symlink_to(file)
    reject(file, childlink)
    fifo = root / "fifo"
    fifo.mkdir()
    os.mkfifo(fifo / "pipe")
    reject(None, fifo)
    reject(None, os.pathsep.join([str(empty)] * 33), b"directory limit exceeded")
    da, db = root / "many-a", root / "many-b"
    da.mkdir(); db.mkdir()
    for i in range(128): (da / str(i)).write_bytes(b"")
    for i in range(129): (db / str(i)).write_bytes(b"")
    reject(None, str(da) + os.pathsep + str(db), b"too many entries")
    countfile, countdir = root / "count", root / "countdir"
    countfile.write_bytes(pem(*([b"AQ=="] * 4096)))
    countdir.mkdir()
    assert run(fixture, countfile).stdout == b"01\n"
    (countdir / "a").write_bytes(pem(b"AQ=="))
    reject(countfile, countdir, b"certificate count exceeded")
    bigfile, bigdir = root / "bigfile", root / "bigdir"
    with bigfile.open("wb") as f: f.truncate(16 * 1024 * 1024)
    bigdir.mkdir()
    with (bigdir / "a").open("wb") as f: f.truncate(16 * 1024 * 1024)
    (bigdir / "b").write_bytes(b"x")
    reject(bigfile, bigdir, b"too large")
print("pinned override synthetic comparisons and bounds passed")
