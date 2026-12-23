import os
import subprocess
import sys
import tempfile
with tempfile.TemporaryDirectory(prefix="pqc-single-limits-") as temp:
    root = os.path.realpath(temp)
    with open(os.path.join(root, "data"), "wb") as f: f.write(bytes([0, 1, 255]))
    with open(os.path.join(root, "empty"), "wb"): pass
    with open(os.path.join(root, "big"), "wb") as f: f.truncate(16 * 1024 * 1024)
    subprocess.run([sys.argv[1], root], check=True, timeout=30)
