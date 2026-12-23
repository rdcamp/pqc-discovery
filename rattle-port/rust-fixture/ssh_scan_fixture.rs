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
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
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
    let ep = Endpoint { host: "127.0.0.1".into(), port };
    let finding = ssh::scan(&ep, Duration::from_secs(2)).await;
    server.join().unwrap();
    println!("{}", serde_json::to_string_pretty(&report::Report::new(vec![finding])).unwrap());
}
