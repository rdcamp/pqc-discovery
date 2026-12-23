# Read-only local protocol observations: initialize, then only ping.
import json
import select
import subprocess
import sys
cases = {
    "normal": b'{"jsonrpc":"2.0","method":"ping","id":2}',
    "string_id": b'{"jsonrpc":"2.0","method":"ping","id":"x"}',
    "null_id": b'{"jsonrpc":"2.0","method":"ping","id":null}',
    "fractional_id": b'{"jsonrpc":"2.0","method":"ping","id":1.0}',
    "large_id": b'{"jsonrpc":"2.0","method":"ping","id":9223372036854775808}',
    "null_params": b'{"jsonrpc":"2.0","method":"ping","id":2,"params":null}',
    "array_params": b'{"jsonrpc":"2.0","method":"ping","id":2,"params":[]}',
    "duplicate_id": b'{"jsonrpc":"2.0","method":"ping","id":1,"id":2}',
    "extra_result": b'{"jsonrpc":"2.0","method":"ping","id":2,"result":{}}',
    "wrong_version": b'{"jsonrpc":"1.0","method":"ping","id":2}',
}
init = {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}}
note = b'{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
cases.update({f"num_{v}": ('{"jsonrpc":"2.0","method":"ping","id":' + v + '}').encode() for v in ["1.5", "1e0", "1e3", "-0.0", "0.1", "9007199254740993.0", "9223372036854775807.0", "-9223372036854775808.0"]})
cases.update({f"edge_{v}": ('{"jsonrpc":"2.0","method":"ping","id":' + v + '}').encode() for v in ["2147483647", "2147483648", "-2147483648", "-2147483649", "4294967296", "9007199254740991", "9223372036854775807", "-9223372036854775808", "2147483647.0", "2147483648.0"]})
for label, case in cases.items():
    p = subprocess.Popen([sys.argv[1], "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        p.stdin.write(json.dumps(init).encode() + b'\n')
        p.stdin.flush()
        if not select.select([p.stdout], [], [], 5)[0]:
            raise RuntimeError("initialize timeout")
        response = p.stdout.readline()
        if not response or "result" not in json.loads(response):
            raise RuntimeError("initialize failed: " + repr(response))
        p.stdin.write(note + case + b'\n')
        p.stdin.flush()
        ready = select.select([p.stdout], [], [], 1)[0]
        result = p.stdout.readline().decode().strip() if ready else "timeout"
        print(label, result if result else "eof")
    finally:
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=5)
