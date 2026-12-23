import json
import select
import subprocess
import sys
exe = sys.argv[1]
p = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
def read():
    assert select.select([p.stdout], [], [], 5)[0], 'frame timeout'
    return json.loads(p.stdout.readline())
try:
    p.stdin.write(b'\xc3')
    p.stdin.flush()
    assert not select.select([p.stdout], [], [], 0.1)[0], 'premature frame'
    p.stdin.write(b'\xa9\r\n')
    p.stdin.flush()
    assert read() == chr(0xe9)
    p.stdin.write(b'\n')
    p.stdin.flush()
    assert read() == ''
    p.stdin.write(b'final')
    p.stdin.close()
    assert read() == 'final'
    assert p.wait(timeout=5) == 0
finally:
    if p.poll() is None:
        p.kill()
        p.wait()
for data in (b'\xff\n', b'a' * 1048577 + b'\n'):
    result = subprocess.run([exe], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    assert result.returncode == 1 and result.stdout == b'', (result.returncode, result.stdout)
result = subprocess.run([exe], input=b"one\ntwo\n", stdout=subprocess.PIPE, timeout=5)
assert result.returncode == 0 and [json.loads(x) for x in result.stdout.splitlines()] == ["one", "two"]
print('fragmented and coalesced pipe framing cases passed')
