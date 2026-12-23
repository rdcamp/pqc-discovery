fn main() {
    for offset in 0..256 {
        let mut bytes = [0u8; 16];
        for i in 0..16 { bytes[i] = (offset + i * 37) as u8; }
        println!("urn:uuid:{}", uuid::Builder::from_random_bytes(bytes).into_uuid());
    }
}
