import os
import select
import subprocess
import sys
import tempfile

fixture = sys.argv[1]
def run(path):
    p = subprocess.run([fixture, path], input="\n", text=True, capture_output=True, timeout=10, check=True)
    return p.stdout.splitlines()

def expected(path):
    return ["ready"] + ["name=" + n.hex() for n in sorted(os.listdir(os.fsencode(path)))]

with tempfile.TemporaryDirectory(prefix="pqc-readdir-test-") as raw:
    root = os.path.realpath(raw)
    directory = os.path.join(root, "dir")
    os.mkdir(directory)
    assert run(directory) == ["ready"]
    for name in ["alpha", "zeta", "line\nbreak", "café"]:
        with open(os.path.join(directory, name), "wb") as f:
            f.write(b"x")
    os.mkdir(os.path.join(directory, "subdir"))
    os.mkfifo(os.path.join(directory, "fifo"))
    os.symlink("alpha", os.path.join(directory, "link"))
    assert run(directory) == expected(directory)
    os.symlink(directory, os.path.join(root, "dirlink"))
    for path in [os.path.join(root, "dirlink"), os.path.join(root, "missing"), os.path.join(directory, "alpha")]:
        assert run(path) == ["rejected: directory open rejected"], path
    old_names = expected(directory)[1:]
    p = subprocess.Popen([fixture, directory], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        assert select.select([p.stdout], [], [], 10)[0], "no ready"
        assert p.stdout.readline().strip() == "ready"
        os.rename(directory, os.path.join(root, "old"))
        os.mkdir(directory)
        with open(os.path.join(directory, "replacement"), "wb") as f:
            f.write(b"new")
        out, err = p.communicate("\n", timeout=10)
        assert p.returncode == 0, err
        assert out.splitlines() == old_names, (out, old_names)
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
    bounded = os.path.join(root, "bounded")
    os.mkdir(bounded)
    for i in range(256):
        open(os.path.join(bounded, f"{i:03d}"), "wb").close()
    assert run(bounded) == expected(bounded)
    open(os.path.join(bounded, "extra"), "wb").close()
    assert run(bounded) == ["ready", "rejected: too many entries"]
print("readdir synthetic comparison passed")
