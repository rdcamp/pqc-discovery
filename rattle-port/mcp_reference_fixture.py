import json
import select
import subprocess
import sys
p = subprocess.Popen([sys.argv[1], '--mcp'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
def send(msg):
    p.stdin.write((json.dumps(msg, separators=(',', ':')) + '\n').encode())
    p.stdin.flush()
def request(msg):
    send(msg)
    if not select.select([p.stdout], [], [], 5)[0]:
        raise RuntimeError('no response')
    line = p.stdout.readline()
    print(json.dumps(json.loads(line), indent=2, sort_keys=True))
try:
    request({'jsonrpc':'2.0', 'id':1, 'method':'initialize', 'params':{'protocolVersion':'2025-03-26', 'capabilities':{}, 'clientInfo':{'name':'fixture','version':'1'}}})
    send({'jsonrpc':'2.0', 'method':'notifications/initialized'})
    request({'jsonrpc':'2.0', 'id':2, 'method':'ping'})
    request({'jsonrpc':'2.0', 'id':3, 'method':'tools/list'})
finally:
    p.stdin.close()
    p.terminate()
    p.wait(timeout=5)
