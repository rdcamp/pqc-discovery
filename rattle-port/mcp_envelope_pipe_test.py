import json
import select
import subprocess
import sys
exe = sys.argv[1]
data = (b'{"jsonrpc":"2.0","method":"p\\u0069ng","id":"s"}\r\n'
        b'{"jsonrpc":"2.0","method":"ping","id":null}\n'
        b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
r = subprocess.run([exe], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
assert r.returncode == 0, r
assert [json.loads(x) for x in r.stdout.splitlines()] == [
    {"kind":"request","method":"ping"}, {"kind":"invalid"},
    {"kind":"notification","method":"notifications/initialized"}]
r = subprocess.run([exe], input=b'\xff\n', stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
assert r.returncode == 1 and not r.stdout, r
p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    p.stdin.write(b'{"jsonrpc":"2.0","method":"caf\xc3')
    p.stdin.flush()
    assert not select.select([p.stdout], [], [], 0.1)[0]
    p.stdin.write(b'\xa9","id":1}\n')
    p.stdin.flush()
    assert select.select([p.stdout], [], [], 5)[0]
    assert json.loads(p.stdout.readline()) == {"kind":"request","method":"caf\u00e9"}
    p.stdin.close()
    assert p.wait(timeout=5) == 0
finally:
    if p.poll() is None:
        p.kill()
        p.wait()
print("envelope pipe tests passed")
