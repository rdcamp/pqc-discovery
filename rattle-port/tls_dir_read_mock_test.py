import os
from pathlib import Path
import subprocess
import tempfile

here = Path(__file__).resolve().parent
original = (here / "tls_dir_read_fixture.rt").read_text()
with tempfile.TemporaryDirectory(prefix="pqc-dir-read-mock-") as raw:
    tmp = Path(raw)
    lib, log, fdlog = tmp / "mock.dylib", tmp / "events", tmp / "fd"
    child = tmp / "child"
    child.write_bytes(b"data")
    subprocess.run(["cc", "-dynamiclib", str(here / "tls_dir_read_mock.c"), "-o", str(lib)], check=True)
    assert original.count("/usr/lib/libSystem.B.dylib") == 1
    src = original.replace("/usr/lib/libSystem.B.dylib", str(lib))
    symbols = ["open", "close", "fdopendir", "readdir", "closedir", "__error", "dirfd", "openat"]
    for symbol in symbols:
        old = 'b"' + symbol + '\\0"'
        new = 'b"mock_' + ("error" if symbol == "__error" else symbol) + '\\0"'
        assert src.count(old) == 1, old
        src = src.replace(old, new)
    old_main = "fn main() {\n    match run() {"
    new_main = '''unsafe extern "C" { fn fcntl(fd: i32, cmd: i32) -> i32; }
fn main() {
    let result = run();
    let events = std::fs::read_to_string(std::env::var("PQC_READDIR_LOG").unwrap()).unwrap_or_default().replace("\\n", ",");
    println!("events={}", events);
    let child = std::fs::read_to_string(std::env::var("PQC_DIR_FD").unwrap()).unwrap_or_default();
    if !child.is_empty() {
        let fd: i32 = child.parse().unwrap();
        println!("child_closed={}", unsafe { fcntl(fd, 1) } == -1);
    }
    match result {'''
    assert src.count(old_main) == 1
    src = src.replace(old_main, new_main)
    def build(source, label):
        path, binary = tmp / (label + ".rt"), tmp / label
        path.write_text(source)
        subprocess.run(["rattle-mac", "build", str(path), "-o", str(binary)], check=True)
        return binary
    def check(binary, mode, child_path, expected):
        for path in (log, fdlog):
            if path.exists(): path.unlink()
        env = dict(os.environ, PQC_READDIR_CASE=mode, PQC_READDIR_LOG=str(log), PQC_DIR_FD=str(fdlog), PQC_DIR_CHILD=str(child_path))
        p = subprocess.run([str(binary), "ignored"], input="\n\n", env=env, text=True, capture_output=True, timeout=10, check=True)
        lines = p.stdout.splitlines()
        assert len(lines) == len(expected) and all(g == w or (w.endswith("*") and g.startswith(w[:-1])) for g, w in zip(lines, expected)), (mode, p.stdout, p.stderr, expected)
    binary = build(src, "fixture")
    prefix = "events=open,fdopendir,readdir,readdir,"
    check(binary, "open", child, ["events=open,", "rejected: directory open rejected"])
    check(binary, "fdopendir", child, ["events=open,fdopendir,close,", "rejected: fdopendir rejected"])
    check(binary, "null_errno", child, ["events=open,fdopendir,closedir,", "rejected: errno unavailable"])
    check(binary, "eio", child, ["ready", "events=open,fdopendir,readdir,closedir,", "rejected: readdir failed"])
    check(binary, "bad_len", child, ["ready", "events=open,fdopendir,readdir,closedir,", "rejected: invalid dirent"])
    check(binary, "dirfd", child, ["ready", prefix + "dirfd,closedir,", "rejected: dirfd rejected"])
    check(binary, "child", child, ["ready", "enumerated", prefix + "dirfd,openat,closedir,", "rejected: child open rejected"])
    check(binary, "ok", child, ["ready", "enumerated", prefix + "dirfd,openat,closedir,", "child_closed=true", "item=6162:64617461"])
    check(binary, "ok", tmp, ["ready", "enumerated", prefix + "dirfd,openat,closedir,", "child_closed=true", "rejected: not a regular file"])
    check(binary, "read_error", child, ["ready", "enumerated", prefix + "dirfd,openat,closedir,", "child_closed=true", "rejected: read: *"])
    child.write_bytes(b"x" * 1025)
    check(binary, "ok", child, ["ready", "enumerated", prefix + "dirfd,openat,closedir,", "child_closed=true", "rejected: file too large"])
    # Negative control: leak the reader only in a temporary test copy.
    needle = 'file.take(1025).read_to_end(&mut data).map_err(|e| format!("read: {}", e))?;'
    replacement = 'let mut reader = file.take(1025); reader.read_to_end(&mut data).map_err(|e| format!("read: {}", e))?; std::mem::forget(reader);'
    assert src.count(needle) == 1
    child.write_bytes(b"data")
    check(build(src.replace(needle, replacement), "leaky"), "ok", child, ["ready", "enumerated", prefix + "dirfd,openat,closedir,", "child_closed=false", "item=6162:64617461"])
    for i, symbol in enumerate(symbols):
        name = "mock_" + ("error" if symbol == "__error" else symbol)
        needle = 'b"' + name + '\\0"'
        assert src.count(needle) == 1
        missing = src.replace(needle, 'b"mock_missing\\0"')
        check(build(missing, "missing" + str(i)), "ok", child, ["events=", "rejected: symbols unavailable"])
    unavailable = src.replace(str(lib), str(tmp / "absent.dylib"))
    check(build(unavailable, "unavailable"), "ok", child, ["events=", "rejected: library unavailable"])
print("directory-read mock, pre-exit cleanup checks passed")
