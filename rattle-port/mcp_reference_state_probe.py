# Local control-message observations only. No tool calls.
import json
import select
import subprocess
import sys
def req(method, ident, params=None):
    m = {"jsonrpc":"2.0", "method":method, "id":ident}
    if params is not None:
        m["params"] = params
    return m
params = {"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture","version":"1"}}
init = req("initialize", 1, params)
note = {"jsonrpc":"2.0","method":"notifications/initialized"}
cases = {
    "pre_ping": [req("ping", 2)],
    "pre_list": [req("tools/list", 2)],
    "no_notification": [init, req("ping", 2)],
    "normal": [init, note, req("ping", 2)],
    "repeat_init": [init, note, req("initialize", 2, params)],
    "unknown": [init, note, req("unknown/method", 2)],
    "bad_init": [req("initialize", 1, {})],
    "other_version": [req("initialize", 1, {**params,"protocolVersion":"1999-01-01"})],
}
cases.update({f"version_{v}": [req("initialize", 1, {**params, "protocolVersion":v})] for v in ["2024-11-05","2025-03-26","2025-06-18","2025-11-25","2026-01-01",""]})
for label, messages in cases.items():
    p = subprocess.Popen([sys.argv[1], "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        for m in messages:
            try:
                p.stdin.write(json.dumps(m).encode() + b'\n')
                p.stdin.flush()
            except BrokenPipeError:
                print(label, "broken pipe")
                break
            ready = select.select([p.stdout], [], [], 2 if "id" in m else 0.2)[0]
            if ready:
                line = p.stdout.readline()
                print(label, m["method"], line.decode().strip() if line else "eof")
                if not line:
                    break
            else:
                print(label, m["method"], "timeout")
    finally:
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=5)
