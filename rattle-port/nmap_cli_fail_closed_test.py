# Local-only preflight checks. No external targets are used.
import os
from pathlib import Path
import socket
import subprocess
import sys
cli = sys.argv[1]
def run_case(kind):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(0.2)
        port = listener.getsockname()[1]
        ssh = f'<port protocol="tcp" portid="{port}"><state state="open"/><service name="ssh"/></port>'
        https = f'<port protocol="tcp" portid="{port}"><state state="open"/><service name="https"/></port>'
        host = '<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports>'
        if kind in ("mixed", "mixed-local"):
            xml = f'<nmaprun>{host}{ssh}{https}</ports></host></nmaprun>'
            args = ["--local"] if kind == "mixed-local" else []
        elif kind == "malformed":
            xml = f'<nmaprun>{host}{ssh}</ports></host>'
            args = ["--ssh", f"127.0.0.1:{port}"]
        else:
            other = '<port protocol="tcp" portid="1"><state state="open"/><service name="ssh"/></port>'
            xml = f'<nmaprun>{host}{ssh}{other}</ports></host></nmaprun>'
            args = ["--max-targets", "1"]
        p = subprocess.run([cli, *args, "--nmap-xml", "-"], input=xml.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5, env=dict(os.environ, PATH=str(Path("rattle-port/fixtures/bin").resolve())))
        assert p.returncode == 2 and not p.stdout, (kind, p.returncode, p.stdout, p.stderr)
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            pass
        else:
            conn.close()
            raise AssertionError(f"{kind} connected before preflight failed")
for case in ("mixed", "mixed-local", "malformed", "max-targets"):
    run_case(case)
print("XML preflight failed without connecting in four local cases")
