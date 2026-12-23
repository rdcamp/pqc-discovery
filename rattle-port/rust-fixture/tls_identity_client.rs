// Loopback-only test client using Rustls; not part of the Rattle port.
use std::{net::TcpStream, sync::Arc, time::Duration};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 { return Err("usage: client port anchor.pem name".into()); }
    let port: u16 = args[1].parse()?;
    let cert = CertificateDer::from_pem_file(&args[2])?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert)?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?.with_root_certificates(roots).with_no_client_auth();
    let name = ServerName::try_from(args[3].clone())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name)?;
    let mut socket = TcpStream::connect(("127.0.0.1", port))?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    while conn.is_handshaking() { conn.complete_io(&mut socket)?; }
    println!("rust fixture handshake verified");
    Ok(())
}
