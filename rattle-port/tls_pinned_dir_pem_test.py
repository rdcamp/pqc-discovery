import os
import subprocess
import sys
import tempfile

fixture, reference = sys.argv[1:3]
def pem(*values):
    return b"".join(b"-----BEGIN CERTIFICATE-----\n" + v + b"\n-----END CERTIFICATE-----\n" for v in values)
def run(path):
    return subprocess.run([fixture, path], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=15)
def rust(path):
    env = os.environ.copy()
    env.pop("SSL_CERT_FILE", None)
    env["SSL_CERT_DIR"] = path
    return subprocess.run([reference], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=15)
def match(path):
    got, expected = run(path), rust(path)
    assert got.stderr.strip() == expected.stderr.strip() == b"errors=0", (got.stderr, expected.stderr)
    assert got.stdout == expected.stdout, (got.stdout, expected.stdout)
def reject(path, detail):
    got = run(path)
    assert got.stdout == b"" and detail in got.stderr, (got.stdout, got.stderr)
with tempfile.TemporaryDirectory(prefix="pqc-pinned-pem-test-") as temp:
    root = os.path.realpath(temp)
    clean = os.path.join(root, "clean")
    os.mkdir(clean)
    match(clean)
    with open(os.path.join(clean, "a"), "wb") as f: f.write(pem(b"Ag==", b"AQ=="))
    with open(os.path.join(clean, "b"), "wb") as f: f.write(pem(b"AQ==", b"Aw=="))
    match(clean)
    got = run(clean)
    assert got.stdout == b"01\n02\n03\n", got.stdout
    malformed = os.path.join(root, "malformed")
    os.mkdir(malformed)
    with open(os.path.join(malformed, "a"), "wb") as f: f.write(pem(b"AQ=="))
    with open(os.path.join(malformed, "z"), "wb") as f: f.write(pem(b"!!!!"))
    reject(malformed, b"PEM parse error")
    linkdir = os.path.join(root, "linkdir")
    os.mkdir(linkdir)
    os.symlink(os.path.join(clean, "a"), os.path.join(linkdir, "link"))
    reject(linkdir, b"error=")
    pathlink = os.path.join(root, "pathlink")
    os.symlink(clean, pathlink)
    reject(pathlink, b"error=")
    fifo = os.path.join(root, "fifo")
    os.mkdir(fifo)
    os.mkfifo(os.path.join(fifo, "pipe"))
    reject(fifo, b"error=")
    too_many = os.path.join(root, "too-many")
    os.mkdir(too_many)
    for i in range(257):
        with open(os.path.join(too_many, str(i)), "wb"): pass
    reject(too_many, b"too many entries")
    count = os.path.join(root, "count")
    os.mkdir(count)
    with open(os.path.join(count, "a"), "wb") as f: f.write(pem(*([b"AQ=="] * 4096)))
    assert run(count).stdout == b"01\n"
    with open(os.path.join(count, "z"), "wb"): pass
    assert run(count).stdout == b"01\n"
    with open(os.path.join(count, "z"), "wb") as f: f.write(pem(b"AQ=="))
    reject(count, b"certificate count exceeded")
    os.unlink(os.path.join(count, "z"))
    with open(os.path.join(count, "a"), "ab") as f: f.write(pem(b"AQ=="))
    reject(count, b"certificate count exceeded")
    big = os.path.join(root, "big")
    os.mkdir(big)
    with open(os.path.join(big, "a"), "wb") as f: f.truncate(16 * 1024 * 1024 + 1)
    reject(big, b"error=")
print("pinned directory PEM comparison and fail-closed cases passed")
