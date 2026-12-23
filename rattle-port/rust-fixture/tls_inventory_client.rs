#[path = "../../src/report.rs"] mod report;
#[path = "../../src/tls.rs"] mod tls;
use std::path::PathBuf;
use std::time::Duration;
struct Endpoint { host: String, port: u16 }
impl Endpoint { fn label(&self) -> String { format!("{}:{}", self.host, self.port) } }
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let port: u16 = args.next().unwrap().parse().unwrap();
    let ca = PathBuf::from(args.next().unwrap());
    assert!(args.next().is_none());
    let ep = Endpoint { host: "localhost".into(), port };
    let trust = tls::load_trust(Some(ca)).unwrap();
    let hybrid = std::env::var("PQC_FIXTURE_HYBRID").is_ok();
    let finding = tls::scan(&ep, Duration::from_secs(2), hybrid, &trust).await;
    println!("{}", serde_json::to_string(&finding).unwrap());
}
