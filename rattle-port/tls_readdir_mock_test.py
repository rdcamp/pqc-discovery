import os
from pathlib import Path
import subprocess
import tempfile

here = Path(__file__).resolve().parent
original = (here / "tls_readdir_fixture.rt").read_text()
with tempfile.TemporaryDirectory(prefix="pqc-readdir-mock-") as raw:
    tmp = Path(raw)
    lib = tmp / "mock.dylib"
    log = tmp / "events"
    subprocess.run(["cc", "-dynamiclib", str(here / "tls_readdir_mock.c"), "-o", str(lib)], check=True)
    src = original
    assert src.count("/usr/lib/libSystem.B.dylib") == 1
    src = src.replace("/usr/lib/libSystem.B.dylib", str(lib))
    symbols = ["open", "close", "fdopendir", "readdir", "closedir", "__error"]
    for symbol in symbols:
        old = 'b"' + symbol + '\\0"'
        new = 'b"mock_' + ("error" if symbol == "__error" else symbol) + '\\0"'
        assert src.count(old) == 1, old
        src = src.replace(old, new)
    old_main = 'fn main() {\n    match run() {'
    new_main = 'fn main() {\n    let result = run();\n    let events = std::fs::read_to_string(std::env::var("PQC_READDIR_LOG").unwrap()).unwrap_or_default().replace("\\n", ",");\n    println!("events={}", events);\n    match result {'
    assert src.count(old_main) == 1
    src = src.replace(old_main, new_main)
    def build(source, label):
        path = tmp / (label + ".rt")
        binary = tmp / label
        path.write_text(source)
        subprocess.run(["rattle-mac", "build", str(path), "-o", str(binary)], check=True)
        return binary
    def run(binary, mode, expected):
        if log.exists():
            log.unlink()
        env = dict(os.environ, PQC_READDIR_CASE=mode, PQC_READDIR_LOG=str(log))
        p = subprocess.run([str(binary), "ignored"], env=env, input="\n", text=True, capture_output=True, timeout=10, check=True)
        assert p.stdout.splitlines() == expected, (mode, p.stdout, p.stderr, expected)
    binary = build(src, "fixture")
    run(binary, "ok", ["ready", "events=open,fdopendir,readdir,readdir,closedir,", "name=6162"])
    run(binary, "open", ["events=open,", "rejected: directory open rejected"])
    run(binary, "fdopendir", ["events=open,fdopendir,close,", "rejected: fdopendir rejected"])
    run(binary, "null_errno", ["events=open,fdopendir,closedir,", "rejected: errno unavailable"])
    run(binary, "eio", ["ready", "events=open,fdopendir,readdir,closedir,", "rejected: readdir failed"])
    run(binary, "bad_len", ["ready", "events=open,fdopendir,readdir,closedir,", "rejected: invalid dirent"])
    for mode in ["embedded_nul", "no_nul"]:
        run(binary, mode, ["ready", "events=open,fdopendir,readdir,closedir,", "rejected: invalid name"])
    for i, symbol in enumerate(symbols):
        name = "mock_" + ("error" if symbol == "__error" else symbol)
        needle = 'b"' + name + '\\0"'
        assert src.count(needle) == 1
        missing = src.replace(needle, 'b"mock_missing\\0"')
        run(build(missing, f"missing{i}"), "ok", ["events=", "rejected: symbols unavailable"])
    unavailable = src.replace(str(lib), str(tmp / "absent.dylib"))
    run(build(unavailable, "unavailable"), "ok", ["events=", "rejected: library unavailable"])
print("readdir injected failure and pre-exit cleanup checks passed")
