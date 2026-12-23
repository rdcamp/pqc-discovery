fn main() {
    for code in 0u32..128 {
        let value = format!("a{}z", char::from_u32(code).unwrap());
        println!("{}", serde_json::to_string(&value).unwrap());
    }
    let codes = [0x80u32, 0xff, 0x100, 0x2028, 0x2029, 0x20ac, 0x1f600, 0x10ffff];
    for code in codes {
        let value = format!("a{}z", char::from_u32(code).unwrap());
        println!("{}", serde_json::to_string(&value).unwrap());
    }
}
