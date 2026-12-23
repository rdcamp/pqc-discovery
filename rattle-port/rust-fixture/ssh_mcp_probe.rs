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
    let target = format!("127.0.0.1:{}", port);
    let mut child = std::process::Command::new("target/debug/pqc-discovery")
        .arg("--mcp").stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null()).spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
    writeln!(input, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{{}},\"clientInfo\":{{\"name\":\"fixture\",\"version\":\"1\"}}}}}}").unwrap();
    input.flush().unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(&mut output, &mut line).unwrap();
    assert!(line.contains("\"result\""));
    writeln!(input, "{{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{{\"name\":\"scan_ssh\",\"arguments\":{{\"target\":\"{}\"}}}}}}", target).unwrap();
    input.flush().unwrap();
    line.clear();
    std::io::BufRead::read_line(&mut output, &mut line).unwrap();
    child.kill().unwrap();
    child.wait().unwrap();
    server.join().unwrap();
    println!("{}", line);
}
