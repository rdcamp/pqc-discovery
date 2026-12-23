use std::fmt::Write as _;
fn main() {
    let result = rustls_native_certs::load_native_certs();
    eprintln!("errors={}", result.errors.len());
    let mut certs: Vec<Vec<u8>> = result.certs.into_iter().map(|c| c.as_ref().to_vec()).collect();
    certs.sort();
    for cert in certs {
        let mut hex = String::with_capacity(cert.len() * 2);
        for byte in cert { write!(&mut hex, "{byte:02x}").unwrap(); }
        println!("{hex}");
    }
}
