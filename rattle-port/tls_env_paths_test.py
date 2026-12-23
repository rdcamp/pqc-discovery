import os
import subprocess
import sys
import tempfile

fixture, reference = sys.argv[1:3]
def environment(file_value, dir_value):
    env = os.environb.copy()
    env.pop(b"SSL_CERT_FILE", None)
    env.pop(b"SSL_CERT_DIR", None)
    if file_value is not None:
        env[b"SSL_CERT_FILE"] = file_value
    if dir_value is not None:
        env[b"SSL_CERT_DIR"] = dir_value
    return env

def run(program, file_value, dir_value):
    return subprocess.run([program], env=environment(file_value, dir_value), check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

cases = [(None, None), (b"", None), (None, b""), (None, b"::"), (None, b"a::b:"), (b"/", b"./:../"), (b"file:with:colon", b" spaced :/tmp"), (b"\xfffile", b"\xfe:a:\xff"), (b"", b":a:")]
for file_value, dir_value in cases:
    dirs = [] if dir_value is None else [p for p in dir_value.split(b":") if p]
    overridden = file_value is not None or bool(dirs)
    expected = ["override=" + str(overridden).lower(), "file=" + ("none" if file_value is None else file_value.hex())]
    expected.extend("dir=" + path.hex() for path in dirs)
    actual = run(fixture, file_value, dir_value).stdout.decode().splitlines()
    assert actual == expected, (file_value, dir_value, actual, expected)

with tempfile.TemporaryDirectory(prefix="pqc-env-") as temp:
    root = os.fsencode(temp)
    file_path = root + b"/file.pem"
    d1 = root + b"/d1"
    d2 = root + b"/d2"
    os.mkdir(d1)
    os.mkdir(d2)
    def pem(path, b64):
        with open(path, "wb") as out:
            out.write(b"-----BEGIN CERTIFICATE-----\n" + b64 + b"\n-----END CERTIFICATE-----\n")
    pem(file_path, b"AQ==")
    pem(d1 + b"/one.pem", b"Ag==")
    pem(d2 + b"/two.pem", b"Aw==")
    observations = [(file_path, None, [b"01"]), (None, d1, [b"02"]), (None, b":" + d1 + b"::" + d2 + b":", [b"02", b"03"]), (file_path, d2, [b"01", b"03"])]
    for file_value, dir_value, certs in observations:
        result = run(reference, file_value, dir_value)
        assert result.stdout.splitlines() == certs and result.stderr.strip() == b"errors=0", (result.stdout, result.stderr)
    empty_file = run(reference, b"", None)
    assert empty_file.stdout == b"" and empty_file.stderr.strip() == b"errors=1", (empty_file.stdout, empty_file.stderr)
    baseline = run(reference, None, None)
    empty_dirs = run(reference, None, b"::")
    assert (empty_dirs.stdout, empty_dirs.stderr) == (baseline.stdout, baseline.stderr)
print("env path selection cases and Rust observable override cases passed")
