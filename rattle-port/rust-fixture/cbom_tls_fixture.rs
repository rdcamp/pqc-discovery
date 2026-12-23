#[path = "../../src/report.rs"] mod report;
#[path = "../../src/cbom.rs"] mod cbom;
fn finding(probe: &str, suite: &str, group: &str, version: &str) -> report::Finding {
    let mut f = report::Finding::unknown("host:443".into(), probe, "synthetic");
    f.status = report::Status::Observed;
    if !suite.is_empty() { f.evidence.insert("cipher_suite".into(), suite.into()); }
    if !group.is_empty() { f.evidence.insert("key_exchange".into(), group.into()); }
    if !version.is_empty() { f.evidence.insert("protocol".into(), version.into()); }
    f
}
fn main() {
    let mut c = finding("tls", "TLS13_AES_128_GCM_SHA256", "X25519", "TLSv1_3");
    c.evidence.insert("certificate_subject".into(), "CN=fixture\"name".into());
    c.evidence.insert("certificate_issuer".into(), "CN=issuer".into());
    c.evidence.insert("certificate_not_after_rfc3339".into(), "2028-01-01T00:00:00Z".into());
    c.evidence.insert("certificate_public_key_algorithm".into(), "unrecognized; inspect the OID".into());
    c.evidence.insert("certificate_public_key_algorithm_oid".into(), "1.2.3.4".into());
    c.evidence.insert("certificate_signature_algorithm".into(), "rsa-sha256".into());
    c.evidence.insert("certificate_signature_algorithm_oid".into(), "1.2.840.113549.1.1.11".into());
    let mut d = finding("tls_hybrid", "", "", "");
    d.evidence.insert("certificate_subject".into(), "CN=empty".into());
    let mut e = finding("tls", "", "", "");
    e.evidence.insert("certificate_subject".into(), "CN=no-oid".into());
    e.evidence.insert("certificate_public_key_algorithm".into(), "unrecognized; inspect the OID".into());
    e.evidence.insert("certificate_signature_algorithm".into(), "unrecognized; inspect the OID".into());
    let report = report::Report::new(vec![
        finding("tls", "TLS13_AES_128_GCM_SHA256", "X25519MLKEM768", "TLSv1_3"),
        finding("tls_hybrid", "TLS13_AES_256_GCM_SHA384", "", "TLSv1_2"),
        finding("tls", "TLS13_CHACHA20_POLY1305_SHA256", "X25519", "other"),
        finding("tls", "unknown\"suite", "", ""),
        finding("tls", "", "group", ""),
        c,
        d,
        e,
    ]);
    let mut value = serde_json::to_value(cbom::from_report(&report).unwrap()).unwrap();
    value["serialNumber"] = "urn:uuid:00000000-0000-4000-8000-000000000000".into();
    value["metadata"]["timestamp"] = "2026-01-01T00:00:00Z".into();
    value["metadata"]["tools"]["components"][0]["name"] = "pqc-discovery".into();
    println!("{}", value);
}
