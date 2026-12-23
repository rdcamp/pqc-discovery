# Local control-message observations only; no tool calls.
import json, select, subprocess, sys
base = '{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}'
cases = {
    "valid": base,
    "missing_protocol": '{"capabilities":{},"clientInfo":{"name":"f","version":"1"}}',
    "null_protocol": '{"protocolVersion":null,"capabilities":{},"clientInfo":{"name":"f","version":"1"}}',
    "missing_capabilities": '{"protocolVersion":"2025-03-26","clientInfo":{"name":"f","version":"1"}}',
    "null_capabilities": '{"protocolVersion":"2025-03-26","capabilities":null,"clientInfo":{"name":"f","version":"1"}}',
    "missing_client": '{"protocolVersion":"2025-03-26","capabilities":{}}',
    "empty_client": '{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{}}',
    "missing_name": '{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"version":"1"}}',
    "missing_version": '{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"f"}}',
    "empty_strings": '{"protocolVersion":"","capabilities":{},"clientInfo":{"name":"","version":""}}',
    "extra_fields": '{"protocolVersion":"2025-03-26","capabilities":{"foo":1},"clientInfo":{"name":"f","version":"1","extra":true},"extra":true}',
    "duplicate_protocol": '{"protocolVersion":"2025-03-26","protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"f","version":"1"}}',
    "duplicate_name": '{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"f","name":"g","version":"1"}}',
    "wrong_caps": '{"protocolVersion":"2025-03-26","capabilities":[],"clientInfo":{"name":"f","version":"1"}}',
    "wrong_client": '{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":"f"}',
}
for label, params in cases.items():
    p = subprocess.Popen([sys.argv[1], "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        p.stdin.write(('{"jsonrpc":"2.0","id":1,"method":"initialize","params":' + params + '}\n').encode())
        p.stdin.flush()
        ready = select.select([p.stdout], [], [], 2)[0]
        line = p.stdout.readline() if ready else b""
        print(label, line.decode().strip() if line else "timeout/eof")
    finally:
        if p.poll() is None: p.terminate()
        p.wait(timeout=5)
