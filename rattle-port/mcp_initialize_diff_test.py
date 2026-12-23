# Isolated control messages only. Does not run tool calls.
import json, select, subprocess, sys
fixture, reference = sys.argv[1:3]
def rust(raw):
    p = subprocess.Popen([reference, "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        p.stdin.write(raw + b"\n"); p.stdin.flush()
        assert select.select([p.stdout], [], [], 5)[0], "reference timeout"
        return json.loads(p.stdout.readline())
    finally:
        if p.poll() is None: p.terminate()
        p.wait(timeout=5)
def rattle(raw):
    return subprocess.run([fixture], input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
base = {"capabilities": {}, "clientInfo": {"name": "fixture", "version": "1"}}
for version in ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-01-01", ""]:
    for ident in [0, -42, 9223372036854775807, 'a"b\né']:
        message = {"jsonrpc":"2.0", "id": ident, "method":"initialize", "params": {**base, "protocolVersion":version}}
        raw = json.dumps(message, ensure_ascii=False).encode()
        a, b = rattle(raw), rust(raw)
        assert a.returncode == 0 and json.loads(a.stdout) == b, (message, a.returncode, a.stdout, a.stderr, b)
bad = [
    '{}',
    '{"capabilities":{},"clientInfo":{"name":"f","version":"1"}}',
    '{"protocolVersion":null,"capabilities":{},"clientInfo":{"name":"f","version":"1"}}',
    '{"protocolVersion":"2025-03-26","clientInfo":{"name":"f","version":"1"}}',
    '{"protocolVersion":"2025-03-26","capabilities":[],"clientInfo":{"name":"f","version":"1"}}',
    '{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"version":"1"}}',
    '{"protocolVersion":"2025-03-26","protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"f","version":"1"}}',
    '{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"f","name":"g","version":"1"}}',
]
for params in bad:
    raw = ('{"jsonrpc":"2.0","id":1,"method":"initialize","params":' + params + '}').encode()
    a, b = rattle(raw), rust(raw)
    assert a.returncode == 3 and b["error"]["code"] == -32602, (params, a.returncode, b)
# Reference accepts unknown fields; this narrow helper rejects them.
extra = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{"foo":1},"clientInfo":{"name":"f","version":"1"},"extra":true}}'
assert rattle(extra).returncode == 3 and "result" in rust(extra)
notification = b'{"jsonrpc":"2.0","method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"f","version":"1"}}}'
n = rattle(notification)
assert n.returncode == 0 and not n.stdout
print("initialize differential cases passed; extra-field divergence confirmed")
