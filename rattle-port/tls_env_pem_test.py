import os
import subprocess
import sys
import tempfile
fixture, reference = sys.argv[1:3]
def run(program, file_value=None, dir_value=None):
    env = os.environb.copy()
    env.pop(b"SSL_CERT_FILE", None)
    env.pop(b"SSL_CERT_DIR", None)
    if file_value is not None: env[b"SSL_CERT_FILE"] = file_value
    if dir_value is not None: env[b"SSL_CERT_DIR"] = dir_value
    return subprocess.run([program], env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10)
def bad(file_value=None, dir_value=None, detail=b"error="):
    got = run(fixture, file_value, dir_value)
    assert got.stdout == b"" and detail in got.stderr, (got.stdout, got.stderr)
def pem(*values):
    return b"".join(b"-----BEGIN CERTIFICATE-----\n" + v + b"\n-----END CERTIFICATE-----\n" for v in values)
with tempfile.TemporaryDirectory(prefix="pqc-loader-") as temp:
    root = os.fsencode(temp)
    d1, d2 = root + b"/d1", root + b"/d2"
    os.mkdir(d1); os.mkdir(d2)
    file1 = root + b"/file.pem"
    with open(file1, "wb") as f: f.write(pem(b"AQ=="))
    with open(d1 + b"/b", "wb") as f: f.write(pem(b"Ag==", b"AQ=="))
    os.link(file1, d1 + b"/hardlink")
    os.mkdir(d1 + b"/subdir")
    with open(d2 + b"/c", "wb") as f: f.write(pem(b"Aw=="))
    for f, d in [(file1, None), (None, d1), (None, d1 + b":" + d2), (file1, d1 + b":" + d2)]:
        got, expected = run(fixture, f, d), run(reference, f, d)
        assert got.stderr.strip() == expected.stderr.strip() == b"errors=0", (got.stderr, expected.stderr)
        assert got.stdout == expected.stdout, (got.stdout, expected.stdout)
    bad(None, None, b"no override")
    bad(b"", None)
    bad(file1, root + b"/missing", b"directory")
    bad_file = root + b"/bad.pem"
    with open(bad_file, "wb") as f: f.write(pem(b"AQ==", b"!!!!"))
    bad(bad_file, None, b"PEM parse error")
    link = root + b"/link"
    os.symlink(file1, link)
    bad(link, None)
    os.symlink(d1, root + b"/dirlink")
    bad(None, root + b"/dirlink", b"directory symlinks unsupported")
    os.symlink(b"does-not-exist", d1 + b"/dangling")
    bad(None, d1, b"symlinks unsupported")
    os.unlink(d1 + b"/dangling")
    fifo = root + b"/fifo"
    os.mkfifo(fifo)
    bad(fifo, None, b"not a regular file")
    big = root + b"/big"
    with open(big, "wb") as f: f.truncate(16 * 1024 * 1024 + 1)
    bad(big, None, b"input limit exceeded")
    bad(None, b":".join([d2] * 33), b"directory limit exceeded")
    many = root + b"/many"
    os.mkdir(many)
    for i in range(257):
        with open(many + b"/" + str(i).encode(), "wb"): pass
    bad(None, many, b"entry limit exceeded")
print("override loader differential and fail-closed cases passed")
