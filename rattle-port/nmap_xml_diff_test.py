# Differential parser-only test; no discovered endpoint is contacted.
import itertools, subprocess, sys
rt, rust = sys.argv[1:3]
def run(path, xml):
    p = subprocess.run([path], input=xml.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
    return (p.returncode == 0, p.stdout if p.returncode == 0 else b"")
cases = []
for state, proto, port, service, tunnel in itertools.product(
        ["up", "down"], ["tcp", "udp"], [22, 443, 8443, 80],
        ["ssh", "https", "http", "other"], ["", "ssl"]):
    xml = f'<nmaprun><host><status state="{state}"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="{proto}" portid="{port}"><state state="open"/><service name="{service}" tunnel="{tunnel}"/></port></ports></host></nmaprun>'
    cases.append((f"{state}/{proto}/{port}/{service}/{tunnel}", xml))
cases += [
    ("empty", "<nmaprun/>"),
    ("wrong root", "<wrong/>"),
    ("truncated", "<nmaprun><host>"),
    ("fixture", open("rattle-port/nmap_fixture.xml").read()),
    ("doctype", '<!DOCTYPE nmaprun><nmaprun/>'),
    ("missing status", '<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/></host></nmaprun>'),
    ("missing address", '<nmaprun><host><status state="up"/></host></nmaprun>'),
    ("bad port", '<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="99999"><state state="open"/></port></ports></host></nmaprun>'),
    ("duplicate status", '<nmaprun><host><status state="up"/><status state="down"/><address addr="127.0.0.1" addrtype="ipv4"/></host></nmaprun>'),
    ("ipv6", '<nmaprun><host><status state="up"/><address addr="::1" addrtype="ipv6"/><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>'),
]
mismatches = []
for label, xml in cases:
    a, b = run(rt, xml), run(rust, xml)
    if a != b: mismatches.append((label, a, b))
print(f"{len(cases)} cases, {len(mismatches)} mismatches")
for m in mismatches[:20]: print(m)
if mismatches: sys.exit(1)
