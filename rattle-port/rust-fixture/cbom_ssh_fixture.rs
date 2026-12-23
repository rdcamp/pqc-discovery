#[path = "../../src/report.rs"]
mod report;
#[path = "../../src/cbom.rs"]
mod cbom;
fn main() {
    let mut a = report::Finding::unknown("example:22".into(), "ssh", "synthetic");
    a.status = report::Status::Observed;
    a.evidence.insert("server_identification".into(), "SSH-2.0-Test".into());
    a.evidence.insert("advertised_key_exchange".into(), "curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com,mlkem768x25519-sha256,,quoted\"name".into());
    a.evidence.insert("advertised_host_key_algorithms".into(), "ssh-ed25519,mlkem768x25519-sha256@openssh.com".into());
    let mut b = report::Finding::unknown("empty:22".into(), "ssh", "synthetic");
    b.status = report::Status::Observed;
    b.evidence.insert("server_identification".into(), "not an SSH banner".into());
    b.evidence.insert("advertised_key_exchange".into(), "ext-info-s,,kex-strict-s".into());
    let mut c = report::Finding::unknown("alias:22".into(), "ssh", "synthetic");
    c.status = report::Status::Observed;
    c.evidence.insert("server_identification".into(), "SSH--x".into());
    c.evidence.insert("advertised_key_exchange".into(), "mlkem768x25519-sha256@openssh.com".into());
    let ignored = report::Finding::unknown("unknown:22".into(), "ssh", "failed");
    let report = report::Report::new(vec![a, b, c, ignored]);
    let mut value = serde_json::to_value(cbom::from_report(&report).unwrap()).unwrap();
    value["serialNumber"] = "urn:uuid:00000000-0000-4000-8000-000000000000".into();
    value["metadata"]["timestamp"] = "2026-01-01T00:00:00Z".into();
    value["metadata"]["tools"]["components"][0]["name"] = "pqc-discovery".into();
    println!("{}", value);
}
