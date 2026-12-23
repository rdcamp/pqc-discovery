import os
import resource
import subprocess
import sys
import tempfile
from pathlib import Path

exe = sys.argv[1]
symlink_error = "rejected: open rejected: symlink in path or symlink loop (not followed)" if sys.argv[2:] == ["--single-read"] else "rejected: open rejected"
def check(path, expected):
    args = [exe] if path is None else [exe, path]
    p = subprocess.run(args, capture_output=True, text=True, timeout=3, check=True)
    assert p.stdout.strip() == expected, (path, p.stdout, p.stderr)

with tempfile.TemporaryDirectory(prefix="pqc-nofollow-") as root:
    base = Path(os.path.realpath(root))
    (base / "file").write_bytes(b"abc")
    (base / "empty").write_bytes(b"")
    (base / "limit").write_bytes(b"x" * 1024)
    (base / "large").write_bytes(b"x" * 1025)
    (base / "link").symlink_to("file")
    (base / "dangling").symlink_to("absent")
    os.mkfifo(base / "fifo")
    (base / "dir").mkdir()
    (base / "dir" / "file").write_bytes(b"abc")
    (base / "dirlink").symlink_to("dir")
    raw = os.fsencode(base) + b"/utf8-\xc3\xa9"
    with open(raw, "wb") as f:
        f.write(b"xyz")
    check(None, "rejected: missing path")
    check(base / "file", "opened 3")
    check(base / "empty", "opened 0")
    check(base / "limit", "opened 1024")
    check(base / "large", "rejected: too large")
    check(base / "link", symlink_error)
    check(base / "dangling", symlink_error)
    check(base / "absent", "rejected: open rejected")
    check(base / "dir", "rejected: not a regular file")
    check(base / "fifo", "rejected: not a regular file")
    check(raw, "opened 3")
    # O_NOFOLLOW_ANY rejects symlinks in every tested component.
    check(base / "dirlink" / "file", symlink_error)
    def limit_fds():
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    for path in (base / "file", base / "dir", base / "large", base / "link"):
        p = subprocess.run([exe, path, "repeat"], capture_output=True, text=True, timeout=10, check=True, preexec_fn=limit_fds)
        assert p.stdout.strip() == "repeat stable", (path, p.stdout, p.stderr)
    for target, allowed in ((base / "file", True), (base / "link", False), (base / "dirlink" / "file", False)):
        try:
            fd = os.open(target, os.O_RDONLY | 0x20000000 | os.O_NONBLOCK)
        except OSError:
            assert not allowed, target
        else:
            os.close(fd)
            assert allowed, target
print("nofollow-any fixture cases passed")
