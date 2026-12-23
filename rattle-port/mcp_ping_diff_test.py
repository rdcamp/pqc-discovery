import json
import select
import subprocess
import sys
fixture, reference = sys.argv[1:3]
for ident in [0, -42, 9223372036854775807, -9223372036854775808, "", "a\"b\n", "caf\u00e9"]:
    data = json.dumps({"jsonrpc":"2.0","id":ident,"method":"ping"}, ensure_ascii=False).encode()
    r = subprocess.run([fixture], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    assert r.returncode == 0, r
    p = subprocess.Popen([reference, "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        p.stdin.write(data + b'\n')
        p.stdin.flush()
        assert select.select([p.stdout], [], [], 5)[0]
        line = p.stdout.readline()
        assert line, "reference EOF"
        assert json.loads(r.stdout) == json.loads(line), (ident, r.stdout, line)
    finally:
        if p.poll() is None:
            p.terminate()
        p.wait(timeout=5)
print("ping differential cases passed")
