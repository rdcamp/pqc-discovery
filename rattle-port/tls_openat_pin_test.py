import os
import select
import subprocess
import sys
import tempfile

fixture = sys.argv[1]
def run(directory, name):
    p = subprocess.run([fixture, directory, name], input="\n", text=True,
                       capture_output=True, timeout=10, check=True)
    return p.stdout.splitlines()

with tempfile.TemporaryDirectory(prefix="pqc-openat-pin-") as root:
    root = os.path.realpath(root)
    d = os.path.join(root, "dir")
    os.mkdir(d)
    with open(os.path.join(d, "f"), "wb") as f:
        f.write(b"old")
    got = run(d, "f")
    assert got == ["ready", "data=6f6c64"], got
    for name in ("", ".", "..", "a/b", "missing"):
        assert any(s.startswith("rejected:") for s in run(d, name)), name
    os.symlink("f", os.path.join(d, "link"))
    os.mkdir(os.path.join(d, "subdir"))
    os.mkfifo(os.path.join(d, "fifo"))
    with open(os.path.join(d, "large"), "wb") as f:
        f.write(b"x" * 1025)
    for name in ("link", "subdir", "fifo", "large"):
        assert any(s.startswith("rejected:") for s in run(d, name)), name
    os.symlink(d, os.path.join(root, "dirlink"))
    assert run(os.path.join(root, "dirlink"), "f")[0].startswith("rejected:")
    p = subprocess.Popen([fixture, d, "f"], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert select.select([p.stdout], [], [], 10)[0], "no ready"
        assert p.stdout.readline().strip() == "ready"
        os.rename(d, os.path.join(root, "old-dir"))
        os.mkdir(d)
        with open(os.path.join(d, "f"), "wb") as f:
            f.write(b"new")
        out, err = p.communicate("\n", timeout=10)
        assert p.returncode == 0, err
        assert out.splitlines() == ["data=6f6c64"], (out, err)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
print("pinned directory and fail-closed cases passed")
