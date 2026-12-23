# Selected local control-message comparisons, including float spellings.
import json
import random
import select
import subprocess
import sys
fixture, reference = sys.argv[1:]
cases = ["0", "-0", "1", "-42", "9223372036854775807", "-9223372036854775808", "9223372036854775808", "-9223372036854775809", "1.0", "-0.0", "1e0", "1e3", "1e-3", "2.000", "2.5", "1e-999", "1e-324", "1.00000000000000001", "1.000000000000001", "9007199254740992.0", "9007199254740993.0", "2147483648.0", "9223372036854774784.0", "9223372036854775807.0", "-9223372036854775808.0", "4294967295.0", "4294967296.0", "1e12", "1e15", "4503599627370496.0", "9007199254740991.0", "-9007199254740991.0", "0.9999999999999999999"]
rng = random.Random(7126)
for _ in range(100):
    value = rng.randrange(-10**16, 10**16)
    cases.append(str(value) + rng.choice([".0", ".00", "e0", "e-1", ".01", ".999"]))
mismatches = []
for raw in cases:
    msg = ('{"jsonrpc":"2.0","method":"ping","id":' + raw + '}').encode()
    got = subprocess.run([fixture], input=msg, capture_output=True, timeout=5)
    ours = json.loads(got.stdout) if got.returncode == 0 else None
    p = subprocess.Popen([reference, "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        p.stdin.write(msg + b"\n")
        p.stdin.flush()
        assert select.select([p.stdout], [], [], 3)[0], raw
        response = json.loads(p.stdout.readline())
        expected = None if "error" in response else response
        if ours != expected:
            print("mismatch", raw, ours, expected, flush=True)
            mismatches.append(raw)
    finally:
        p.terminate()
        p.wait(timeout=5)
print("mismatches:", mismatches)
if mismatches: raise SystemExit(1)
print("numeric ping differential cases passed:", len(cases))
