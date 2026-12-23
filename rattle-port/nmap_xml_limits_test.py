# Local limits checks only; parser fixture does not contact targets.
import subprocess, sys
rt = sys.argv[1]
def run(label, data, expected):
    p = subprocess.run([rt], input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=20)
    assert (p.returncode == 0) == expected, (label, p.returncode, p.stdout, p.stderr[:500])
    assert not p.stdout, (label, p.stdout[:500])
root = b'<nmaprun></nmaprun>'
run("small", root, True)
run("size-over", root + b' ' * (16 * 1024 * 1024 + 1 - len(root)), False)
for n in [64, 65]:
    run(f"depth-{n}", ('<nmaprun>' + '<x>' * n + '</x>' * n + '</nmaprun>').encode(), n == 64)
for n in [256, 257]:
    run(f"attrs-{n}", ('<nmaprun ' + ' '.join(f'a{i}="v"' for i in range(n)) + '></nmaprun>').encode(), n == 256)
for n in [65536, 65537]:
    run(f"attr-value-{n}", ('<nmaprun a="' + 'a' * n + '"></nmaprun>').encode(), n == 65536)
run("events-at", (b"<nmaprun>" + b"<x/>" * 199998 + b"</nmaprun>"), True)
run("events-over", (b"<nmaprun>" + b"<x/>" * 199999 + b"</nmaprun>"), False)
print("selected local XML limits passed")
