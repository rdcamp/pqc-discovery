#[path = "../../src/report.rs"] mod report;
#[path = "../../src/tls.rs"] mod tls;
use std::time::Duration;
struct Endpoint { host: String, port: u16 }
impl Endpoint { fn label(&self) -> String { format!("{}:{}", self.host, self.port) } }
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().unwrap().parse().unwrap();
    assert!(args.next().is_none());
    let ep = Endpoint { host: "localhost".into(), port };
    let trust = tls::load_trust(None).unwrap();
    let finding = tls::scan(&ep, Duration::from_secs(2), false, &trust).await;
    println!("{}", serde_json::to_string(&finding).unwrap());
}
