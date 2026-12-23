# Parser-only edge observations; no network operations.
import subprocess, sys
rt, rust = sys.argv[1:3]
def run(path, xml):
    p = subprocess.run([path], input=xml.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    return (p.returncode == 0, p.stdout if p.returncode == 0 else b"")
port = '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>'
address = '<address addr="127.0.0.1" addrtype="ipv4"/>'
def host(body, status='<status state="up"/>'):
    return '<host>' + status + address + '<ports>' + body + '</ports></host>'
cases = {
  "duplicates": '<nmaprun>' + host(port*2) + host(port) + '</nmaprun>',
  "reordered": '<nmaprun><host><ports>' + port + '</ports>' + address + '<status state="up"/></host></nmaprun>',
  "closed": '<nmaprun>' + host(port.replace('state="open"', 'state="closed"')) + '</nmaprun>',
  "host-no-status": '<nmaprun>' + host(port, '') + '</nmaprun>',
  "service-absent": '<nmaprun>' + host(port.replace('<service name="ssh"/>', '')) + '</nmaprun>',
  "service-extra": '<nmaprun>' + host(port.replace('<service name="ssh"/>', '<service name="ssh" product="OpenSSH" version="9"/>')) + '</nmaprun>',
  "address-extra": '<nmaprun>' + host(port).replace(address, '<address addr="aa:bb" addrtype="mac"/>' + address) + '</nmaprun>',
  "nested-host": '<nmaprun><wrapper>' + host(port) + '</wrapper></nmaprun>',
  "extra-attrs": '<nmaprun scanner="nmap">' + host(port).replace('<host>', '<host starttime="1">') + '</nmaprun>',
  "comment": '<!-- hi --><nmaprun>' + host('<!--inside-->' + port) + '</nmaprun>',
  "space": '<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun>\n' + host(port) + '\n</nmaprun>',
  "entity": '<!DOCTYPE nmaprun [<!ENTITY x "ssh">]><nmaprun>' + host(port.replace('ssh', '&x;')) + '</nmaprun>',
  "outside-entity": '<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///nonexistent-pqc-test">]><nmaprun>' + host(port.replace('ssh', '&x;')) + '</nmaprun>',
  "unclosed": '<nmaprun>' + host(port),
  "two-roots": '<nmaprun/><nmaprun/>',
  "namespace": '<nmaprun xmlns="urn:test">' + host(port) + '</nmaprun>',
}
differences = []
for label, xml in cases.items():
    a, b = run(rt, xml), run(rust, xml)
    if a != b: differences.append((label, a, b))
print(f"{len(cases)} edge cases, {len(differences)} differences")
for x in differences: print(x)
if differences: sys.exit(1)
