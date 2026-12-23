"""Loopback-only guard: help must not connect, read a target file or run inventory."""
import os
import pathlib
import socket
import subprocess
import sys
import tempfile

exe = os.path.abspath(sys.argv[1])
with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    marker = root / "called"
    for name in ("ssh", "openssl", "sshd"):
        stub = root / name
        stub.write_text('#!/bin/sh\nprintf called >> "$MARKER"\nexit 0\n')
        stub.chmod(0o755)
    env = dict(os.environ, PATH=directory, MARKER=str(marker))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.2)
        port = listener.getsockname()[1]
        p = subprocess.run([exe, "--ssh", f"127.0.0.1:{port}", "--local", "--targets", str(root / "missing"), "--help"], capture_output=True, text=True, env=env, timeout=4)
        assert p.returncode == 0 and "experimental Rattle port" in p.stdout and not p.stderr
        assert not marker.exists(), "inventory stub ran"
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            pass
        else:
            conn.close()
            raise AssertionError("help connected to loopback listener")
print("help no-I/O cases passed")
