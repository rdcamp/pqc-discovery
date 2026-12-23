#[path = "../../src/report.rs"] mod report;
struct Endpoint { host: String, port: u16 }
impl Endpoint { fn label(&self) -> String { format!("{}:{}", self.host, self.port) } }
mod ssh { include!("../../src/ssh.rs"); pub fn packet() -> Vec<u8> { client_kexinit().unwrap() } }
use std::io::{Read, Write};
use std::time::Duration;
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let packet = ssh::packet();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut stream = loop { match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && std::time::Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => panic!("fixture accept: {}", e),
        }};
        stream.set_nonblocking(false).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        stream.write_all(b"SSH-2.0-fixture\r\n").unwrap();
        stream.write_all(&packet).unwrap();
        let mut id = vec![0; b"SSH-2.0-pqc-discovery_0.1\r\n".len()];
        stream.read_exact(&mut id).unwrap();
        assert_eq!(id, b"SSH-2.0-pqc-discovery_0.1\r\n");
        let mut size = [0u8; 4];
        stream.read_exact(&mut size).unwrap();
        let size = u32::from_be_bytes(size) as usize;
        assert!(size <= 35000);
        let mut body = vec![0; size];
        stream.read_exact(&mut body).unwrap();
    });
    let mode = std::env::args().nth(1).unwrap_or_else(|| "stdin".into());
    assert!(mode == "stdin" || mode == "file" || mode == "local-stdin");
    let from_stdin = mode != "file";
    let xml = format!(r#"<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="{port}"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>"#);
    let path = std::env::temp_dir().join(format!("pqc-nmap-fixture-{}.xml", std::process::id()));
    let mut command = std::process::Command::new("/tmp/pqc-rt");
    command.arg("--nmap-xml");
    if from_stdin { command.arg("-").stdin(std::process::Stdio::piped()); }
    else { std::fs::write(&path, &xml).unwrap(); command.arg(&path); }
    if mode == "local-stdin" { command.arg("--local").env("PATH", std::env::current_dir().unwrap().join("rattle-port/fixtures/bin")); }
    command.args(["--format", "json"]).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = command.spawn().unwrap();
    if from_stdin { child.stdin.take().unwrap().write_all(xml.as_bytes()).unwrap(); }
    let output = child.wait_with_output().unwrap();
    if mode == "file" { std::fs::remove_file(path).unwrap(); }
    assert!(output.status.success(), "CLI failed: {}", String::from_utf8_lossy(&output.stderr));
    let warning = if mode == "local-stdin" { "Experimental SSH and local inventory port" } else { "Experimental SSH-only port" };
    assert!(String::from_utf8_lossy(&output.stderr).contains(warning));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Experimental Nmap XML import"));
    server.join().unwrap();
    print!("{}", String::from_utf8(output.stdout).unwrap());
}
