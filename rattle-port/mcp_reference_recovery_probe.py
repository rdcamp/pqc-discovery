# Local malformed control-message observations only. No tool calls.
import select
import subprocess
import sys
cases = {
    "syntax": b"{",
    "array": b"[]",
    "blank": b"",
    "null_id": b'{"jsonrpc":"2.0","method":"ping","id":null}',
    "array_params": b'{"jsonrpc":"2.0","method":"ping","id":2,"params":[]}',
    "duplicate_id": b'{"jsonrpc":"2.0","method":"ping","id":1,"id":2}',
}
ping = b'{"jsonrpc":"2.0","method":"ping","id":99}\n'
for label, raw in cases.items():
    p = subprocess.Popen([sys.argv[1], "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    try:
        p.stdin.write(raw + b"\n")
        p.stdin.flush()
        ready = select.select([p.stdout], [], [], 1)[0]
        print(label, "first", p.stdout.readline().decode().strip() if ready else "timeout")
        try:
            p.stdin.write(ping)
            p.stdin.flush()
            ready = select.select([p.stdout], [], [], 1)[0]
            print(label, "next", p.stdout.readline().decode().strip() if ready else "timeout")
        except BrokenPipeError:
            print(label, "broken pipe")
    finally:
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=5)
