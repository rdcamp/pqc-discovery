// Restrict the original collector to synthetic commands, even when run directly.
#[path = "../../src/report.rs"]
mod report;
#[path = "../../src/inventory.rs"]
mod inventory;
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let fixture_path = std::env::current_dir().unwrap().join("rattle-port/fixtures/bin");
    std::env::set_var("PATH", fixture_path);
    let findings = inventory::collect(std::time::Duration::from_secs(2)).await;
    println!("{}", serde_json::to_string(&report::Report::new(findings)).unwrap());
}
