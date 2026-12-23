"""Compare synthetic SSH responses, normalizing only the ephemeral loopback target."""
import copy
import json
import pathlib
import sys
def normalize(path):
    outer = json.loads(pathlib.Path(path).read_text())
    assert outer["id"] == 2 and outer["result"]["isError"] is False
    content = outer["result"]["content"]
    assert len(content) == 1 and content[0]["type"] == "text"
    report = json.loads(content[0]["text"])
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    assert finding["target"].startswith("127.0.0.1:")
    finding["target"] = "loopback"
    content[0]["text"] = report
    return outer
actual, expected = map(normalize, sys.argv[1:3])
assert actual == expected, (actual, expected)
control = copy.deepcopy(actual)
control["result"]["content"][0]["text"]["findings"][0]["target"] = "changed"
assert control != expected
print("loopback SSH response matched after target normalization")
