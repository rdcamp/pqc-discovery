#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Endpoint { host: String, port: u16 }
impl std::str::FromStr for Endpoint {
    type Err = String;
    fn from_str(_: &str) -> Result<Self, Self::Err> { Err("unused in this fixture".into()) }
}
mod targets {
    include!("../../src/targets.rs");
    pub fn run() {
        let xml = r#"<!DOCTYPE nmaprun><nmaprun><host><status state="down"/><address addr="bad" addrtype="ipv4"/></host><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/><address addr="2001:db8::1" addrtype="ipv6"/><address addr="aa:bb" addrtype="mac"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port><port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/></port><port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port><port protocol="udp" portid="22"><state state="open"/><service name="ssh"/></port><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>"#;
        let mut t = Targets::new(10);
        t.add_nmap(xml, "fixture").unwrap();
        for e in t.tls { println!("tls {} {}", e.host, e.port); }
        for e in t.ssh { println!("ssh {} {}", e.host, e.port); }
    }
}
fn main() { targets::run(); }
