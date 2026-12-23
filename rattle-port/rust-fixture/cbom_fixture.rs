#[path = "../../src/report.rs"]
mod report;
#[path = "../../src/cbom.rs"]
mod cbom;
fn main() {
    let finding = report::Finding::unknown("host\"é".into(), "tls", "fail\n");
    let mut local = report::Finding::unknown("local".into(), "openssl_version", "none");
    local.status = report::Status::Observed;
    local.evidence.insert("version".into(), "OpenSSL\nv1".into());
    let mut ssh_local = report::Finding::unknown("local".into(), "ssh_version", "none");
    ssh_local.status = report::Status::Observed;
    let report = report::Report::new(vec![finding, local, ssh_local]);
    let mut value = serde_json::to_value(cbom::from_report(&report).unwrap()).unwrap();
    value["serialNumber"] = "urn:uuid:00000000-0000-4000-8000-000000000000".into();
    value["metadata"]["timestamp"] = "2026-01-01T00:00:00Z".into();
    value["metadata"]["tools"]["components"][0]["name"] = "pqc-discovery".into();
    println!("{}", value);
}
