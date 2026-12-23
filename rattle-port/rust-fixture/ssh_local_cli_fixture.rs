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
    let host = std::env::args().nth(1).unwrap_or_else(|| "localhost".into());
    assert!(host == "localhost" || host == "127.0.0.1");
    let format = std::env::args().nth(2).unwrap_or_else(|| "json".into());
    assert!(["json", "text", "cbom"].contains(&format.as_str()));
    let target = format!("{}:{}", host, port);
    let output = std::process::Command::new("/tmp/pqc-rt").args(["--ssh", &target, "--local", "--format", &format]).env("PATH", std::env::current_dir().unwrap().join("rattle-port/fixtures/bin")).output().unwrap();
    server.join().unwrap();
    assert!(output.status.success(), "CLI failed: {}", String::from_utf8_lossy(&output.stderr));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Experimental SSH and local inventory port"));
    print!("{}", String::from_utf8(output.stdout).unwrap());
}
