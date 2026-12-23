// Fixture-only TLS server: one loopback connection, ephemeral self-signed certificate.
use std::{io::{self, Write}, net::TcpListener, sync::Arc, time::{Duration, Instant}};
use rustls::pki_types::PrivatePkcs8KeyDer;
// Loopback test only: corrupt the handshake signature, not the certificate.
#[derive(Debug)]
struct CorruptKey(Arc<dyn rustls::sign::SigningKey>);
impl rustls::sign::SigningKey for CorruptKey {
    fn choose_scheme(&self, offered: &[rustls::SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        self.0.choose_scheme(offered).map(|s| Box::new(CorruptSigner(s)) as Box<dyn rustls::sign::Signer>)
    }
    fn algorithm(&self) -> rustls::SignatureAlgorithm { self.0.algorithm() }
}
#[derive(Debug)]
struct CorruptSigner(Box<dyn rustls::sign::Signer>);
impl rustls::sign::Signer for CorruptSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let mut signature = self.0.sign(message)?;
        if let Some(last) = signature.last_mut() { *last ^= 1; }
        Ok(signature)
    }
    fn scheme(&self) -> rustls::SignatureScheme { self.0.scheme() }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let (cert, signing_key, anchor, extra_cert) = if std::env::var("PQC_FIXTURE_DN").as_deref() == Ok("chain") {
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())?;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages.push(rcgen::KeyUsagePurpose::KeyCertSign);
        ca_params.distinguished_name = rcgen::DistinguishedName::new();
        ca_params.distinguished_name.push(rcgen::DnType::OrganizationName, "Fixture CA");
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Root");
        let ca_key = rcgen::KeyPair::generate()?;
        let ca_cert = ca_params.self_signed(&ca_key)?;
        let anchor = ca_cert.pem();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".into()])?;
        leaf_params.distinguished_name = rcgen::DistinguishedName::new();
        leaf_params.distinguished_name.push(rcgen::DnType::CommonName, "Leaf");
        let key = rcgen::KeyPair::generate()?;
        (leaf_params.signed_by(&key, &issuer)?, key, anchor, Some(ca_cert.der().clone()))
    } else if let Ok(mode) = std::env::var("PQC_FIXTURE_IDENTITY_MODE") {
        let names: Vec<String> = match mode.as_str() { "cn-only" => vec![], "partial" => vec!["f*.example.test".into()], "wildcard" => vec!["*.example.test".into()], _ => return Err("bad fixture mode".into()) };
        let mut params = rcgen::CertificateParams::new(names)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.distinguished_name.push(rcgen::DnType::CommonName, "localhost");
        let key = rcgen::KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let anchor = cert.pem();
        (cert, key, anchor, None)
    } else if std::env::var_os("PQC_FIXTURE_NOT_AFTER").is_some() || std::env::var_os("PQC_FIXTURE_DN").is_some() || std::env::var_os("PQC_FIXTURE_IP_SAN").is_some() {
        let names = if std::env::var_os("PQC_FIXTURE_IP_SAN").is_some() { vec!["localhost".into(), "127.0.0.1".into(), "::1".into()] } else { vec!["localhost".into()] };
        let mut params = rcgen::CertificateParams::new(names)?;
        if let Ok(value) = std::env::var("PQC_FIXTURE_NOT_AFTER") { params.not_after = time::OffsetDateTime::from_unix_timestamp(value.parse()?)?; }
        if let Ok(mode) = std::env::var("PQC_FIXTURE_DN") {
            let mut dn = rcgen::DistinguishedName::new();
            match mode.as_str() {
                "multi" => {
                    dn.push(rcgen::DnType::CountryName, "US");
                    dn.push(rcgen::DnType::StateOrProvinceName, "Test State");
                    dn.push(rcgen::DnType::LocalityName, "München");
                    dn.push(rcgen::DnType::OrganizationName, "Example, Inc.");
                    dn.push(rcgen::DnType::OrganizationalUnitName, "Research + Dev");
                    dn.push(rcgen::DnType::CommonName, "test.example");
                    dn.push(rcgen::DnType::CustomDnType(vec![0, 9, 2342, 19200300, 100, 1, 25]), "example");
                    dn.push(rcgen::DnType::CustomDnType(vec![1, 2, 840, 113549, 1, 9, 1]), "test@example.test");
                }
                "empty" => {}
                "unsupported" => { dn.push(rcgen::DnType::CustomDnType(vec![1, 2, 3, 4]), "unknown"); }
                _ => return Err("unknown fixture DN".into()),
            }
            params.distinguished_name = dn;
        }
        let key = rcgen::KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        let anchor = cert.pem();
        (cert, key, anchor, None)
    } else {
        let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        let anchor = cert.pem();
        (cert, signing_key, anchor, None)
    };
    let (_, parsed) = x509_parser::parse_x509_certificate(cert.der().as_ref()).expect("fixture cert");
    eprintln!("fixture certificate rust: public_key_oid={} signature_oid={}", parsed.public_key().algorithm.algorithm.to_id_string(), parsed.signature_algorithm.algorithm.to_id_string());
    eprintln!("fixture names rust: subject={}|issuer={}", parsed.subject(), parsed.issuer());
    eprintln!("fixture validity rust: display={}|rfc={}", parsed.validity().not_after, parsed.validity().not_after.to_datetime().format(&time::format_description::well_known::Rfc3339).unwrap());
    if let Some(path) = std::env::args().nth(1) { std::fs::write(path, anchor)?; }
    let mut chain = vec![cert.der().clone()];
    if std::env::var("PQC_FIXTURE_SEND_CHAIN").is_ok() { if let Some(extra) = extra_cert { chain.push(extra); } }
    eprintln!("fixture sent chain length: {}", chain.len());
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Ok(requested) = std::env::var("PQC_FIXTURE_GROUP") {
        provider.kx_groups.retain(|group| format!("{:?}", group.name()) == requested);
        assert!(!provider.kx_groups.is_empty(), "fixture group unavailable");
    }
    // Optional fixture-only suite selection after version argument.
    if let Some(requested) = std::env::args().nth(3) {
        provider.cipher_suites.retain(|suite| format!("{:?}", suite.suite()) == requested);
        assert!(!provider.cipher_suites.is_empty(), "fixture cipher unavailable");
    }
    let provider = Arc::new(provider);
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone());
    // Optional fixture-only TLS 1.2 mode; all existing scripts use default versions.
    let builder = if std::env::args().nth(2).as_deref() == Some("tls12") {
        builder.with_protocol_versions(&[&rustls::version::TLS12])?
    } else {
        builder.with_safe_default_protocol_versions()?
    }.with_no_client_auth();
    let private_key = PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into();
    let config = if std::env::var_os("PQC_FIXTURE_BAD_SIGNATURE").is_some() {
        let key = provider.key_provider.load_private_key(private_key)?;
        let certified = rustls::sign::CertifiedKey::new(chain, Arc::new(CorruptKey(key)));
        builder.with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)))
    } else {
        builder.with_single_cert(chain, private_key)?
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    println!("{}", listener.local_addr()?.port());
    io::stdout().flush()?;
    let deadline = Instant::now() + Duration::from_secs(10);
    // Optional differential fixture: two sequential clients see the same certificate.
    if std::env::var_os("PQC_FIXTURE_TWO_CLIENTS").is_some() {
        let config = Arc::new(config);
        for _ in 0..2 {
            let (mut socket, _) = loop {
                match listener.accept() {
                    Ok(pair) => break pair,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
                    Err(e) => return Err(e.into()),
                }
            };
            socket.set_nonblocking(false)?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            socket.set_write_timeout(Some(Duration::from_secs(3)))?;
            let mut conn = rustls::ServerConnection::new(config.clone())?;
            while conn.is_handshaking() {
                if let Err(e) = conn.complete_io(&mut socket) {
                    eprintln!("fixture handshake error: {e}");
                    break;
                }
            }
            eprintln!("fixture sni: {:?}", conn.server_name());
        }
        return Ok(());
    }
    let (mut socket, _) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => return Err(e.into()),
        }
    };
    socket.set_nonblocking(false)?;
    if let Ok(ms) = std::env::var("PQC_FIXTURE_TRICKLE_MS") {
        let delay = Duration::from_millis(ms.parse()?);
        socket.write_all(&[22, 3, 3, 0, 100])?;
        for _ in 0..20 { std::thread::sleep(delay); if socket.write_all(&[0]).is_err() { break; } }
        return Ok(());
    }
    if let Ok(ms) = std::env::var("PQC_FIXTURE_STALL_MS") { std::thread::sleep(Duration::from_millis(ms.parse()?)); }
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    socket.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut conn = rustls::ServerConnection::new(Arc::new(config))?;
    while conn.is_handshaking() { conn.complete_io(&mut socket)?; }
    eprintln!("fixture negotiated: protocol={:?} cipher={:?} group={:?}", conn.protocol_version().unwrap(), conn.negotiated_cipher_suite().unwrap().suite(), conn.negotiated_key_exchange_group().unwrap().name());
    eprintln!("fixture sni: {:?}", conn.server_name());
    eprintln!("fixture handshake complete");
    Ok(())
}
