#![allow(dead_code)]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Endpoint { host: String, port: u16 }
impl std::str::FromStr for Endpoint {
    type Err = String;
    fn from_str(_: &str) -> Result<Self, Self::Err> { Err("unused".into()) }
}
mod targets {
    include!("../../src/targets.rs");
    pub fn run(xml: &str) -> Result<()> {
        let mut t = Targets::new(100);
        t.add_nmap(xml, "fixture")?;
        for e in t.tls { println!("tls {} {}", e.host, e.port); }
        for e in t.ssh { println!("ssh {} {}", e.host, e.port); }
        Ok(())
    }
}
fn main() {
    use std::io::Read;
    let mut s = String::new();
    if std::io::stdin().read_to_string(&mut s).is_err() || targets::run(&s).is_err() {
        std::process::exit(2);
    }
}
