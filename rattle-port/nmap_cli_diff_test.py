# Synthetic loopback fixtures only; the XML fixture invokes /tmp/pqc-rt.
import json
import subprocess
from pathlib import Path
root = Path("rattle-port/rust-fixture/target/debug")
def report(exe, *args):
    data = subprocess.check_output([str(root / exe), *args], timeout=15)
    result = json.loads(data)
    assert len(result["findings"]) == 1
    result["findings"][0]["target"] = "loopback"
    return result
stdin = report("ssh-xml-cli-fixture", "stdin")
file = report("ssh-xml-cli-fixture", "file")
rust = report("ssh-scan-fixture")
assert stdin == file == rust
print("XML file/stdin match Rust SSH fixture after target normalization")
local_xml = json.loads(subprocess.check_output([str(root / "ssh-xml-cli-fixture"), "local-stdin"], timeout=15))
local_direct = json.loads(subprocess.check_output([str(root / "ssh-local-cli-fixture"), "127.0.0.1", "json"], timeout=15))
assert len(local_xml["findings"]) == len(local_direct["findings"]) == 5
local_xml["findings"][0]["target"] = local_direct["findings"][0]["target"] = "loopback"
assert local_xml == local_direct
print("XML+local matches direct SSH+local after target normalization")
