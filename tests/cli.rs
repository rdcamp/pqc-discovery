use std::io::Write;
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::thread;

#[test]
fn target_stdin_and_policy_gate_keep_unknown_findings_visible() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (stream, _) = listener.accept().unwrap();
            drop(stream);
        }
    });

    for gated in [false, true] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pqc-discovery"));
        command.args(["--targets", "-", "--format", "json", "--timeout", "2"]);
        if gated {
            command.args(["--fail-on", "high"]);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "ssh 127.0.0.1:{port}").unwrap();
        let output = child.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(if gated { 1 } else { 0 }));
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["findings"][0]["status"], "unknown");
    }
    server.join().unwrap();
}

#[test]
fn target_limit_rejects_cidr_before_scanning() {
    let output = Command::new(env!("CARGO_BIN_EXE_pqc-discovery"))
        .args(["--tls", "192.0.2.0/24:443", "--max-targets", "2"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("target limit"));
    assert!(output.stdout.is_empty());
}
