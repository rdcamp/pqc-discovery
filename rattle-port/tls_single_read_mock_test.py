import os
from pathlib import Path
import subprocess
import tempfile
here = Path(__file__).resolve().parent
with tempfile.TemporaryDirectory(prefix="pqc-single-mock-") as raw:
    tmp = Path(raw)
    lib, log, fdlog = tmp / "mock.dylib", tmp / "events", tmp / "fd"
    child, big, directory = tmp / "child", tmp / "big", tmp / "dir"
    child.write_bytes(b"abc")
    big.write_bytes(b"x" * 1025)
    directory.mkdir()
    subprocess.run(["cc", "-dynamiclib", str(here / "tls_single_read_mock.c"), "-o", str(lib)], check=True)
    host = (here / "tls_dir_read_mac.rt").read_text()
    assert host.count('b"sysctlbyname\\0"') == 1
    host = host.replace('b"sysctlbyname\\0"', 'b"mock_sysctlbyname\\0"')
    (tmp / "tls_dir_read_mac.rt").write_text(host)
    source = (here / "tls_single_read_mac.rt").read_text()
    assert source.count("/usr/lib/libSystem.B.dylib") == 1
    assert source.count('b"open\\0"') == 1
    source = source.replace("/usr/lib/libSystem.B.dylib", str(lib)).replace('b"open\\0"', 'b"mock_single_open\\0"')
    wrapper = r'''
mod tls_dir_read_mac;
mod tls_single_read_mac;
unsafe extern "C" { fn fcntl(fd:i32, cmd:i32) -> i32; fn dup2(old:i32, new:i32) -> i32; }
fn main() {
    let result = tls_single_read_mac::read_file(std::ffi::OsStr::new("ignored"), 1024);
    let events = std::fs::read_to_string(std::env::var("PQC_READDIR_LOG").unwrap()).unwrap_or_default().replace("\n", ",");
    println!("events={}", events);
    let fdtext = std::fs::read_to_string(std::env::var("PQC_DIR_FD").unwrap()).unwrap_or_default();
    if !fdtext.is_empty() {
        let fd:i32 = fdtext.parse().unwrap();
        if std::env::var("LEAK_CONTROL").unwrap_or_default() == "1" { unsafe { dup2(0, fd); } }
        println!("fd_closed={}", unsafe { fcntl(fd, 1) } == -1);
    }
    match result { Ok(bytes) => println!("result=ok {}", bytes.len()), Err(e) => println!("result=err {}", e) }
}
'''
    (tmp / "fixture.rt").write_text(wrapper)
    def build(src, name):
        (tmp / "tls_single_read_mac.rt").write_text(src)
        exe = tmp / name
        subprocess.run(["rattle-mac", "build", str(tmp / "fixture.rt"), "-o", str(exe)], check=True)
        return exe
    def check(exe, mode, path, expected, control=False):
        for p in (log, fdlog):
            if p.exists(): p.unlink()
        env = os.environ.copy()
        env.update(PQC_READDIR_CASE=mode, PQC_READDIR_LOG=str(log), PQC_DIR_CHILD=str(path), PQC_DIR_FD=str(fdlog), LEAK_CONTROL="1" if control else "0")
        p = subprocess.run([str(exe)], env=env, text=True, capture_output=True, check=True, timeout=10)
        lines = p.stdout.splitlines()
        assert len(lines) == len(expected) and all(got.startswith(want) for got, want in zip(lines, expected)), (mode, lines, p.stderr, expected)
    exe = build(source, "fixture")
    prefix = "events=ostype,machine,translated,single_open,"
    check(exe, "ok", child, [prefix, "fd_closed=true", "result=ok 3"])
    check(exe, "ok", child, [prefix, "fd_closed=false", "result=ok 3"], True)
    check(exe, "ok", directory, [prefix, "fd_closed=true", "result=err not a regular file"])
    check(exe, "ok", big, [prefix, "fd_closed=true", "result=err too large"])
    check(exe, "read_error", child, [prefix, "fd_closed=true", "result=err read:"])
    check(exe, "single_open_error", child, [prefix, "result=err open rejected"])
    check(exe, "wrong_os", child, ["events=ostype,", "result=err unsupported platform"])
    missing = source.replace('b"mock_single_open\\0"', 'b"mock_missing\\0"')
    assert missing != source
    check(build(missing, "missing"), "ok", child, ["events=ostype,machine,translated,", "result=err open unavailable"])
print("single-read mock cleanup checks passed")
