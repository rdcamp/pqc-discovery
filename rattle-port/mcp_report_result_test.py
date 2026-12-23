"""Compare wrapper with a locally captured successful SSH MCP response."""
import json
import pathlib
import subprocess
import sys
import tempfile
fixture, reference = sys.argv[1:3]
expected = json.loads(pathlib.Path(reference).read_text())
assert expected["id"] == 2 and expected["result"]["isError"] is False
original_text = expected["result"]["content"][0]["text"]
report = json.loads(original_text)
with tempfile.TemporaryDirectory() as d:
    path = pathlib.Path(d) / "report.json"
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    got = json.loads(subprocess.check_output([fixture, str(path)], timeout=5))
    assert got == expected, (got, expected)
    value = {"x": 'a "b\\ c\né', "list": [1, True]}
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2))
    got = json.loads(subprocess.check_output([fixture, str(path)], timeout=5))
    text = got["result"]["content"][0]["text"]
    assert json.loads(text) == value
    assert text == json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    path.write_text("{bad")
    assert subprocess.run([fixture, str(path)], timeout=5).returncode != 0
print("report response wrapper cases passed")
