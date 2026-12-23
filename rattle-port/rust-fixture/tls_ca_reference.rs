#[path = "../../src/report.rs"] mod report;
#[path = "../../src/tls.rs"] mod tls;
use std::path::PathBuf;
struct Endpoint { host: String, port: u16 }
impl Endpoint { fn label(&self) -> String { format!("{}:{}", self.host, self.port) } }
fn main() {
    let path = PathBuf::from(std::env::args().nth(1).expect("CA path"));
    match tls::load_trust(Some(path)) {
        Ok(_) => println!("loaded"),
        Err(e) => { eprintln!("{e:#}"); println!("rejected"); std::process::exit(1); }
    }
}
