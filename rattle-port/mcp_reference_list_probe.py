# Local tools/list parameter observations only; no tool calls.
import json
import select
import subprocess
import sys
init = {"jsonrpc":"2.0", "id":1, "method":"initialize", "params":{"protocolVersion":"2025-03-26", "capabilities":{}, "clientInfo":{"name":"fixture", "version":"1"}}}
cases = [("absent", None), ("empty", {}), ("cursor", {"cursor":"abc"}), ("cursor-null", {"cursor":None}), ("cursor-number", {"cursor":3}), ("extra", {"foo":True}), ("meta", {"_meta":{}})]
for label, params in cases:
    p = subprocess.Popen([sys.argv[1], "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for msg in [init, {"jsonrpc":"2.0", "id":2, "method":"tools/list", **({} if params is None else {"params":params})}]:
            p.stdin.write(json.dumps(msg).encode() + b"\n")
            p.stdin.flush()
            assert select.select([p.stdout], [], [], 3)[0], label
            response = json.loads(p.stdout.readline())
        print(label, json.dumps(response, separators=(",", ":")), flush=True)
    finally:
        p.terminate()
        p.wait(timeout=5)
