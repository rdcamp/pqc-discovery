use std::io::Read;
fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    match serde_json::from_slice::<serde_json::Value>(&input) {
        Ok(v) => println!("{}", serde_json::to_string(&v).unwrap()),
        Err(_) => std::process::exit(1),
    }
}
