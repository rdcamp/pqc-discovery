import os
import select
import subprocess
import sys
import tempfile

fixture = sys.argv[1]
def put(path, data):
    with open(path, "wb") as f:
        f.write(data)
def run(path):
    p = subprocess.run([fixture, path], input="\n\n", text=True, capture_output=True, timeout=10, check=True)
    return p.stdout.splitlines()
def expected(path):
    result = ["ready", "enumerated"]
    base = os.fsencode(path)
    for name in sorted(os.listdir(base)):
        with open(os.path.join(base, name), "rb") as f:
            result.append("item=" + name.hex() + ":" + f.read().hex())
    return result
def launch(path):
    p = subprocess.Popen([fixture, path], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert select.select([p.stdout], [], [], 10)[0], "no ready"
    assert p.stdout.readline().strip() == "ready"
    return p
def enumerate_now(p):
    p.stdin.write("\n")
    p.stdin.flush()
    assert select.select([p.stdout], [], [], 10)[0], "no enumerated"
    assert p.stdout.readline().strip() == "enumerated"
def finish(p):
    out, err = p.communicate("\n", timeout=10)
    assert p.returncode == 0, err
    return out.splitlines()

with tempfile.TemporaryDirectory(prefix="pqc-dir-read-test-") as raw:
    root = os.path.realpath(raw)
    d = os.path.join(root, "clean")
    os.mkdir(d)
    assert run(d) == ["ready", "enumerated"]
    put(os.path.join(d, "alpha"), b"one")
    put(os.path.join(d, "café"), b"\x00\xff")
    assert run(d) == expected(d)
    os.symlink(d, os.path.join(root, "dirlink"))
    assert run(os.path.join(root, "dirlink")) == ["rejected: directory open rejected"]
    bad = os.path.join(root, "bad")
    os.mkdir(bad)
    put(os.path.join(bad, "a"), b"good")
    os.symlink("a", os.path.join(bad, "z"))
    assert run(bad) == ["ready", "enumerated", "rejected: child open rejected"]
    os.unlink(os.path.join(bad, "z"))
    os.mkdir(os.path.join(bad, "z"))
    assert run(bad) == ["ready", "enumerated", "rejected: not a regular file"]
    os.rmdir(os.path.join(bad, "z"))
    os.mkfifo(os.path.join(bad, "z"))
    assert run(bad) == ["ready", "enumerated", "rejected: not a regular file"]
    limits = os.path.join(root, "limits")
    os.mkdir(limits)
    for i in range(8):
        put(os.path.join(limits, str(i)), b"x" * 1024)
    assert run(limits) == expected(limits)
    put(os.path.join(limits, "8"), b"x")
    assert run(limits) == ["ready", "enumerated", "rejected: total too large"]
    big = os.path.join(root, "big")
    os.mkdir(big)
    put(os.path.join(big, "f"), b"x" * 1025)
    assert run(big) == ["ready", "enumerated", "rejected: file too large"]
    count = os.path.join(root, "count")
    os.mkdir(count)
    for i in range(256):
        put(os.path.join(count, f"{i:03d}"), b"")
    assert run(count) == expected(count)
    put(os.path.join(count, "extra"), b"")
    assert run(count) == ["ready", "rejected: too many entries"]
    pinned = os.path.join(root, "pinned")
    os.mkdir(pinned)
    put(os.path.join(pinned, "f"), b"old")
    p = launch(pinned)
    try:
        os.rename(pinned, os.path.join(root, "old"))
        os.mkdir(pinned)
        put(os.path.join(pinned, "f"), b"new")
        enumerate_now(p)
        assert finish(p) == ["item=66:6f6c64"]
    finally:
        if p.poll() is None:
            p.kill(); p.wait()
    swap = os.path.join(root, "swap")
    os.mkdir(swap)
    put(os.path.join(swap, "f"), b"old")
    put(os.path.join(root, "outside"), b"outside")
    p = launch(swap)
    try:
        enumerate_now(p)
        os.unlink(os.path.join(swap, "f"))
        os.symlink("../outside", os.path.join(swap, "f"))
        assert finish(p) == ["rejected: child open rejected"]
    finally:
        if p.poll() is None:
            p.kill(); p.wait()
    os.unlink(os.path.join(swap, "f"))
    put(os.path.join(swap, "f"), b"old")
    p = launch(swap)
    try:
        enumerate_now(p)
        os.unlink(os.path.join(swap, "f"))
        put(os.path.join(swap, "f"), b"new")
        assert finish(p) == ["item=66:6e6577"]
    finally:
        if p.poll() is None:
            p.kill(); p.wait()
print("pinned enumerate/open synthetic checks passed")
