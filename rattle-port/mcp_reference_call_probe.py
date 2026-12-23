"""Observe invalid local MCP calls only: no endpoint string is supplied."""
import json
import select
import subprocess
import sys
p = subprocess.Popen([sys.argv[1], "--mcp"], stdin=subprocess.PIPE,
                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
def request(method, ident, params):
    msg = {"jsonrpc": "2.0", "method": method, "id": ident, "params": params}
    p.stdin.write(json.dumps(msg).encode() + b"\n")
    p.stdin.flush()
    ready, _, _ = select.select([p.stdout], [], [], 3)
    if not ready:
        raise RuntimeError("response timeout")
    line = p.stdout.readline()
    if not line:
        raise RuntimeError("closed stdout")
    return json.loads(line)
try:
    init = {"protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "fixture", "version": "1"}}
    print("init", request("initialize", 1, init))
    cases = [{}, {"name": "unknown"}, {"name": "scan_ssh"},
             {"name": "scan_ssh", "arguments": {}},
             {"name": "scan_ssh", "arguments": {"target": 1}},
             {"name": "scan_tls", "arguments": {"target": None}}]
    for i, params in enumerate(cases, 2):
        print(params, request("tools/call", i, params))
finally:
    if p.poll() is None:
        p.terminate()
    p.wait(timeout=5)
