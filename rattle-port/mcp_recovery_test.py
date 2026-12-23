"""Bounded local regression: malformed messages followed by a ping."""
import json
import select
import subprocess
import sys

CASES = {
    "syntax": (b"{", None),
    "blank": (b"", None),
    "array": (b"[]", -32600),
    "null_id": (b'{"jsonrpc":"2.0","method":"ping","id":null}', -32600),
    "array_params": (b'{"jsonrpc":"2.0","method":"ping","id":2,"params":[]}', -32600),
    "duplicate_id": (b'{"jsonrpc":"2.0","method":"ping","id":1,"id":2}', -32600),
}
PING = b'{"jsonrpc":"2.0","method":"ping","id":99}\n'

def read_line(proc, timeout):
    ready, _, _ = select.select([proc.stdout], [], [], timeout)
    if not ready:
        return None
    line = proc.stdout.readline()
    if not line:
        raise AssertionError("process closed stdout")
    return json.loads(line)

def exercise(executable):
    for name, (message, error) in CASES.items():
        proc = subprocess.Popen([executable, "--mcp"], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        try:
            proc.stdin.write(message + b"\n")
            proc.stdin.flush()
            first = read_line(proc, 1.0)
            if error is None:
                assert first is None, (name, first)
            else:
                assert first == {"jsonrpc": "2.0", "error": {"code": error,
                                "message": "Invalid request"}}, (name, first)
            proc.stdin.write(PING)
            proc.stdin.flush()
            second = read_line(proc, 2.0)
            assert second == {"jsonrpc": "2.0", "id": 99, "result": {}}, (name, second)
            assert proc.poll() is None, (name, proc.returncode)
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: mcp_recovery_test.py EXECUTABLE")
    exercise(sys.argv[1])
    print("mcp recovery cases passed:", sys.argv[1])
