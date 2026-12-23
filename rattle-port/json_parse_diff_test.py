import json
import random
import subprocess
import sys

rattle, rust = sys.argv[1:]
rng = random.Random(20261222)
pool = [chr(x) for x in list(range(32)) + [34, 47, 92, 65, 127, 0xe9, 0x3bb, 0x2028, 0x1f600]]
def string():
    return ''.join(rng.choice(pool) for _ in range(rng.randrange(12)))
def value(depth=0):
    choices = 5 if depth >= 3 else 7
    kind = rng.randrange(choices)
    if kind == 0: return None
    if kind == 1: return bool(rng.randrange(2))
    if kind == 2: return rng.randrange(-1000000, 1000000)
    if kind == 3: return string()
    if kind == 4: return rng.randrange(-10000, 10000) / 8
    if kind == 5: return [value(depth + 1) for _ in range(rng.randrange(5))]
    return {string(): value(depth + 1) for _ in range(rng.randrange(5))}
def run(exe, data):
    p = subprocess.run([exe], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    if p.returncode not in (0, 1, 2):
        raise AssertionError((exe, p.returncode, data, p.stderr))
    return p
def compare(data):
    a, b = run(rattle, data), run(rust, data)
    if (a.returncode == 0) != (b.returncode == 0):
        raise AssertionError(('acceptance differs', data, a.returncode, b.returncode, a.stderr, b.stderr))
    if a.returncode == 0 and json.loads(a.stdout) != json.loads(b.stdout):
        raise AssertionError(('value differs', data, a.stdout, b.stdout))

cases = [b'null', b'[]', b'{}', b'{"x":1,"x":2}', b'"\\uD83D\\uDE00"', b'"\\u0000"']
cases += [b'', b'01', b'-01', b'1.', b'1e+', b'[1,]', b'{"x":1,}', b'"\\uD800"', b'"\\uDC00"', b'"\\uD800\\u0041"', b'"\\x"', b'true false', b'"\x00"', b'"\xff"', b'"\xef\xbf"']
cases += [b"1e400", b"-1e400", b"1e308", b"1e-400", b"1.7976931348623157e308", b"1.7976931348623159e308"]
generated = []
for i in range(200):
    data = json.dumps(value(), ensure_ascii=(i % 2 == 0), separators=(',', ':')).encode('utf-8')
    generated.append(data)
    cases.append(data)
for data in generated:
    pos = rng.randrange(len(data) + 1)
    replacement = bytes([rng.choice([0, 34, 44, 58, 91, 93, 97, 255])])
    cases.append(data[:pos] + replacement + data[pos + (pos < len(data)):])
for data in cases:
    compare(data)
for data, accepted in [(b'[' * 64 + b'0' + b']' * 64, True), (b'[' * 65 + b'0' + b']' * 65, False), (b'[' + b'0,' * 9998 + b'0]', True), (b'[' + b'0,' * 9999 + b'0]', False), (b'"' + b'a' * 1048575 + b'"', False)]:
    assert (run(rattle, data).returncode == 0) == accepted, ('limit', len(data), accepted)
print('JSON differential cases:', len(cases), 'plus 5 limit cases')
