#[path = "../../src/report.rs"]
mod report;
use std::collections::BTreeMap;
fn main() {
    let mut evidence = BTreeMap::new();
    for code in 0u32..128 { evidence.insert(format!("k{:03}", code), format!("a{}z", char::from_u32(code).unwrap())); }
    let codes = [0x80u32, 0xff, 0x100, 0x2028, 0x2029, 0x20ac, 0x1f600, 0x10ffff];
    for code in codes { evidence.insert(format!("k{:08}", code), format!("a{}z", char::from_u32(code).unwrap())); }
    let finding = report::Finding { target:"fixture".into(), probe:"text".into(), status:report::Status::Observed, priority:report::Priority::Review, evidence, recommendation:"review".into() };
    let report = report::Report::new(vec![finding]);
    report.write_text(&mut std::io::stdout()).unwrap();
}
