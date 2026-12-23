# Local control messages only. Observational probe; no scan tools invoked.
import json
import select
import subprocess
import sys
cases = ["-0", "-0.0", "1.0", "1e0", "1e3", "1e-3", "1.0000000000000001", "1.000000000000001", "2.000", "2.5", "1e-999", "9007199254740992.0", "9007199254740993.0", "2147483648.0", "9223372036854774784.0", "9223372036854775807.0", "-9223372036854775808.0"]
cases += ["4294967295.0", "4294967296.0", "1e12", "1e15", "4503599627370496.0", "9007199254740991.0", "-9007199254740991.0", "0.99999999999999999", "1e-324"]
for number in cases:
    p = subprocess.Popen([sys.argv[1], "--mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        p.stdin.write(('{"jsonrpc":"2.0","method":"ping","id":' + number + '}\n').encode())
        p.stdin.flush()
        ready, _, _ = select.select([p.stdout], [], [], 2)
        assert ready, number
        response = json.loads(p.stdout.readline())
        print(number, json.dumps(response, separators=(",", ":")))
    finally:
        p.terminate()
        p.wait(timeout=5)
