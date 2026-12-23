"""Compare malformed targets only; no endpoint I/O is intended."""
import json
import select
import subprocess
import sys
fixture, reference = sys.argv[1:3]
targets = ["", "host", ":22", "host:0", "host:65536", "host:abc",
           "[broken]:22", "bad host:22", "2001:db8::1:22"]
def request(method, ident, params):
    return {"jsonrpc": "2.0", "method": method, "id": ident, "params": params}
def ask(p, msg):
    p.stdin.write(json.dumps(msg, separators=(",", ":")).encode() + b"\n")
    p.stdin.flush()
    if not select.select([p.stdout], [], [], 3)[0]:
        raise AssertionError("response timeout")
    line = p.stdout.readline()
    if not line:
        raise AssertionError("closed stdout")
    return json.loads(line)
f = subprocess.Popen([fixture], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)
r = subprocess.Popen([reference, "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                     stderr=subprocess.DEVNULL, bufsize=0)
try:
    init = {"protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "fixture", "version": "1"}}
    for p in (f, r):
        assert "result" in ask(p, request("initialize", 1, init))
    ident = 2
    for name in ("scan_ssh", "scan_tls"):
        for target in targets:
            msg = request("tools/call", ident, {"name": name, "arguments": {"target": target}})
            actual, expected = ask(f, msg), ask(r, msg)
            assert expected["result"]["isError"] is True, (target, expected)
            assert actual == expected, (name, target, actual, expected)
            ident += 1
    print("selected invalid target responses matched")
finally:
    for p in (f, r):
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=5)
