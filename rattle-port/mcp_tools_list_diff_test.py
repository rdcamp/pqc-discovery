# Control messages only. This does not invoke either advertised tool.
import json
import select
import subprocess
import sys
fixture, reference = sys.argv[1:]
init = {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}
cases = [{}, {"params":{}}, {"params":None}, {"params":{"cursor":None}}, {"params":{"cursor":"abc"}}]
for ident in [2, -42, "a\nb", 1.0]:
    for fields in cases:
        msg = {"jsonrpc":"2.0","id":ident,"method":"tools/list",**fields}
        data = json.dumps(msg).encode()
        got = subprocess.run([fixture], input=data, capture_output=True, timeout=5)
        ours = json.loads(got.stdout) if got.returncode == 0 else None
        p = subprocess.Popen([reference,"--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        try:
            for request in [init, msg]:
                p.stdin.write(json.dumps(request).encode()+b"\n")
                p.stdin.flush()
                assert select.select([p.stdout], [], [], 3)[0], request
                response = json.loads(p.stdout.readline())
            expected = None if "error" in response else response
            assert ours == expected, (msg, ours, expected)
        finally:
            p.terminate()
            p.wait(timeout=5)
note = subprocess.run([fixture], input=b'{"jsonrpc":"2.0","method":"tools/list","params":{}}', capture_output=True, timeout=5)
assert note.returncode == 0 and not note.stdout
print("tools/list selected differential cases passed", len(cases)*4)
