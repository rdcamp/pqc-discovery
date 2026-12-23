# Local control messages only; no tool calls to the reference or endpoints.
import json
import select
import subprocess
import sys
fixture, reference = sys.argv[1:3]
def req(method, ident, params=None):
    out = {"jsonrpc": "2.0", "method": method, "id": ident}
    if params is not None:
        out["params"] = params
    return out
init = {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "fixture", "version": "1"}}
note = {"jsonrpc": "2.0", "method": "notifications/initialized"}
sequence = [req("ping", 1), req("tools/list", 2), req("initialize", 3, init), note,
            req("tools/list", 4), req("ping", "p"), req("unknown/method", 5),
            req("initialize", 6, init), req("tools/list", 7, {"cursor": "nonempty"}),
            {"jsonrpc": "2.0", "method": "ping"}]
def run(argv):
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    responses = []
    try:
        for msg in sequence:
            p.stdin.write(json.dumps(msg, separators=(",", ":")).encode() + b"\n")
            p.stdin.flush()
            ready = select.select([p.stdout], [], [], 2 if "id" in msg else 0.2)[0]
            if "id" in msg:
                assert ready, (argv, msg, "response timeout")
                line = p.stdout.readline()
                assert line, (argv, msg, "EOF")
                responses.append(json.loads(line))
            else:
                assert not ready, (argv, msg, "unexpected response")
    finally:
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=5)
    return responses
a = run([fixture])
b = run([reference, "--mcp"])
assert len(a) == len(b) == 8
for actual, expected in zip(a, b):
    if "error" in expected:
        assert actual.get("id") == expected.get("id") and actual.get("error", {}).get("code") == expected["error"]["code"], (actual, expected)
    else:
        assert actual == expected, (actual, expected)
print("matched selected control-message sequence; error text excluded")
# Fixture-only refusal: a tool call must not reach even a loopback listener.
import socket
with socket.socket() as listener:
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    listener.settimeout(0.2)
    target = "127.0.0.1:" + str(listener.getsockname()[1])
    messages = [req("initialize", 10, init), req("tools/call", 11, {"name": "scan_ssh", "arguments": {"target": target}})]
    raw = b"".join(json.dumps(msg).encode() + b"\n" for msg in messages)
    result = subprocess.run([fixture], input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    assert result.returncode == 0, (result.returncode, result.stderr)
    replies = [json.loads(line) for line in result.stdout.splitlines()]
    assert len(replies) == 2 and replies[1]["id"] == 11 and replies[1]["error"]["code"] == -32601, replies
    try:
        conn, _ = listener.accept()
    except socket.timeout:
        pass
    else:
        conn.close()
        raise AssertionError("fixture connected to listener")
print("fixture refused tool call without connection")
