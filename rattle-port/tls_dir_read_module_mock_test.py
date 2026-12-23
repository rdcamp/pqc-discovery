import os
from pathlib import Path
import subprocess
import tempfile

here = Path(__file__).resolve().parent
module = (here / "tls_dir_read_mac.rt").read_text()
wrapper = (here / "tls_dir_read_module_fixture.rt").read_text()
with tempfile.TemporaryDirectory(prefix="pqc-dir-module-mock-") as raw:
    tmp = Path(raw)
    lib, log, fdlog, child = tmp / "mock.dylib", tmp / "events", tmp / "fd", tmp / "child"
    child.write_bytes(b"data")
    subprocess.run(["cc", "-dynamiclib", str(here / "tls_dir_read_mock.c"), "-o", str(lib)], check=True)
    assert module.count("/usr/lib/libSystem.B.dylib") == 1
    src = module.replace("/usr/lib/libSystem.B.dylib", str(lib))
    for symbol in ("sysctlbyname", "open", "close", "fdopendir", "readdir", "closedir", "__error", "dirfd", "openat"):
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
    if child.len() > 0 {
        let fd: i32 = child.parse().unwrap();
        println!("child_closed={}", unsafe { fcntl(fd, 1) } == -1);
    }
    match result {'''
    assert wrapper.count(old_main) == 1
    wrapper = wrapper.replace(old_main, new_main)
    (tmp / "fixture.rt").write_text(wrapper)
    def build(source, label):
        (tmp / "tls_dir_read_mac.rt").write_text(source)
        binary = tmp / label
        subprocess.run(["rattle-mac", "build", str(tmp / "fixture.rt"), "-o", str(binary)], check=True)
        return binary
    def check(binary, mode, expected):
        for path in (log, fdlog):
            if path.exists(): path.unlink()
        env = dict(os.environ, PQC_READDIR_CASE=mode, PQC_READDIR_LOG=str(log), PQC_DIR_FD=str(fdlog), PQC_DIR_CHILD=str(child))
        p = subprocess.run([str(binary), "ignored"], input="\n\n", env=env, text=True, capture_output=True, timeout=10, check=True)
        lines = p.stdout.splitlines()
        assert len(lines) == len(expected) and all(g == w or (w.endswith("*") and g.startswith(w[:-1])) for g, w in zip(lines, expected)), (mode, p.stdout, p.stderr, expected)
    binary = build(src, "fixture")
    for mode in ("os_error", "wrong_os", "bad_os_len"):
        check(binary, mode, ["events=ostype,", "rejected: unsupported platform"])
    for mode in ("machine_error", "wrong_machine", "bad_machine_len"):
        check(binary, mode, ["events=ostype,machine,", "rejected: unsupported platform"])
    for mode in ("proc_error", "translated", "bad_proc_len"):
        check(binary, mode, ["events=ostype,machine,translated,", "rejected: unsupported platform"])
    pre = "events=ostype,machine,translated,"
    check(binary, "open", [pre + "open,", "rejected: directory open rejected"])
    check(binary, "dirfd", ["ready", pre + "open,fdopendir,readdir,readdir,dirfd,closedir,", "rejected: dirfd rejected"])
    check(binary, "child", ["ready", "enumerated", pre + "open,fdopendir,readdir,readdir,dirfd,openat,closedir,", "rejected: child open rejected"])
    check(binary, "read_error", ["ready", "enumerated", pre + "open,fdopendir,readdir,readdir,dirfd,openat,closedir,", "child_closed=true", "rejected: read: *"])
    check(binary, "ok", ["ready", "enumerated", pre + "open,fdopendir,readdir,readdir,dirfd,openat,closedir,", "child_closed=true", "item=6162:64617461"])
    needle = 'b"mock_sysctlbyname\\0"'
    assert src.count(needle) == 1
    check(build(src.replace(needle, 'b"mock_missing\\0"'), "missing"), "ok", ["events=", "rejected: unsupported platform"])
print("host guard mock checks passed")
