# Selected loopback finding comparison. Trust detail is intentionally excluded.
import json
import sys
from pathlib import Path
raw = Path(sys.argv[1]).read_text()
reference = json.loads(Path(sys.argv[2]).read_text())
mode, code = sys.argv[3:5]
if (mode, code) not in (("trusted", "0"), ("untrusted", "18"), ("untrusted", "62"), ("untrusted", "10"), ("unknown", "18")):
    raise SystemExit("unexpected fixture mode")
if f"fixture verify_error={code}\n" not in raw or raw.count("finding-json:") != 1:
    raise SystemExit(f"missing fixture result:\n{raw}")
report = json.loads(raw.split("finding-json:", 1)[1])
if len(report["findings"]) != 1:
    raise SystemExit("expected one finding")
actual = report["findings"][0]
if reference["status"] != "observed" or reference["evidence"].get("certificate_trust") != mode:
    raise SystemExit(f"unexpected reference: {reference}")
if "certificate_trust_detail" in actual["evidence"] or "certificate_trust_detail" not in reference["evidence"]:
    raise SystemExit("unexpected trust detail")
reference["evidence"].pop("certificate_trust_detail")
if actual != reference:
    raise SystemExit(f"finding mismatch (excluding trust detail):\nRattle: {actual}\nRust: {reference}")
print(f"matched {mode} finding except trust detail")
