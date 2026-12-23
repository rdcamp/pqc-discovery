#[path = "../../src/report.rs"]
mod report;

fn main() {
    let finding = report::Finding::unknown(String::from("fixture"), "tls", "offline");
    let mut evidence = std::collections::BTreeMap::new();
    evidence.insert("certificate_trust".into(), "unknown".into());
    evidence.insert("escapes".into(), "é\n\"\\\t".into());
    let observed = report::Finding { target: "fixture-2".into(), probe: "ssh".into(), status: report::Status::Observed, priority: report::Priority::High, evidence, recommendation: "review".into() };
    let report = report::Report::new(vec![finding, observed]);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
    println!("--text--");
    report.write_text(&mut std::io::stdout()).unwrap();
    println!("--gate--\n{}", report.fails_high_gate());
    }