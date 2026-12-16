use std::collections::BTreeMap;
use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::parse_x509_certificate;

use crate::report::{Finding, Priority, Status};
use crate::Endpoint;

#[derive(Debug)]
struct InventoryVerifier {
    provider: Arc<CryptoProvider>,
    trust: TrustConfig,
    result: Arc<Mutex<Option<TrustResult>>>,
}

#[derive(Clone, Debug)]
pub(crate) enum TrustConfig {
    Available(Arc<rustls::client::WebPkiServerVerifier>),
    Unavailable(String),
}

#[derive(Debug)]
struct TrustResult {
    status: &'static str,
    detail: String,
}

impl ServerCertVerifier for InventoryVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let result = match &self.trust {
            TrustConfig::Available(verifier) => match verifier.verify_server_cert(
                end_entity,
                intermediates,
                server_name,
                ocsp_response,
                now,
            ) {
                Ok(_) => TrustResult {
                    status: "trusted",
                    detail:
                        "Certificate chain and server name verified; revocation was not checked."
                            .into(),
                },
                Err(err) => TrustResult {
                    status: if matches!(err, rustls::Error::InvalidCertificate(_)) {
                        "untrusted"
                    } else {
                        "unknown"
                    },
                    detail: err.to_string(),
                },
            },
            TrustConfig::Unavailable(err) => TrustResult {
                status: "unknown",
                detail: err.clone(),
            },
        };
        *self.result.lock().map_err(|_| {
            rustls::Error::General("certificate verification result lock poisoned".into())
        })? = Some(result);
        // Continue solely to inventory the endpoint even if its identity is untrusted.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(crate) fn load_trust(ca_file: Option<PathBuf>) -> Result<TrustConfig> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_file {
        let file = File::open(&path).with_context(|| format!("open CA file {}", path.display()))?;
        let certificates = rustls_pemfile::certs(&mut BufReader::new(file))
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("read CA certificates from {}", path.display()))?;
        if certificates.is_empty() {
            return Err(anyhow!(
                "CA file {} contains no certificates",
                path.display()
            ));
        }
        for certificate in certificates {
            roots
                .add(certificate)
                .with_context(|| format!("invalid CA certificate in {}", path.display()))?;
        }
    } else {
        let loaded = rustls_native_certs::load_native_certs();
        if !loaded.errors.is_empty() {
            return Ok(TrustConfig::Unavailable(format!(
                "could not fully load system trust store: {}",
                loaded
                    .errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; ")
            )));
        }
        let (added, rejected) = roots.add_parsable_certificates(loaded.certs);
        if added == 0 || rejected != 0 {
            return Ok(TrustConfig::Unavailable(format!(
                "system trust store contains {added} usable and {rejected} rejected certificates"
            )));
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .context("create certificate verifier")?;
    Ok(TrustConfig::Available(verifier))
}

pub(crate) async fn scan(
    endpoint: &Endpoint,
    timeout: Duration,
    hybrid: bool,
    trust: &TrustConfig,
) -> Finding {
    let probe = if hybrid { "tls_hybrid" } else { "tls" };
    match tokio::time::timeout(timeout, connect(endpoint, hybrid, trust)).await {
        Ok(Ok(evidence)) => {
            let group = evidence.get("key_exchange").map(String::as_str);
            let is_hybrid = group == Some("X25519MLKEM768");
            let trust_status = evidence.get("certificate_trust").map(String::as_str);
            let auth_risk = evidence
                .get("leaf_certificate_authentication_quantum_risk")
                .map(String::as_str);
            let trust_recommendation = match trust_status {
                Some("untrusted") => " Investigate the certificate chain, validity, and server name before trusting this endpoint.",
                Some("unknown") | None => " Resolve the certificate verification error before trusting this endpoint.",
                _ => "",
            };
            let recommendation = if is_hybrid {
                "Hybrid ML-KEM key exchange was negotiated; test client compatibility."
            } else {
                "Inventory data sensitivity and retention; prioritize hybrid PQC key exchange for long-lived sensitive data."
            };
            let auth_recommendation = match auth_risk {
                Some("quantum_vulnerable") => " Quantum-vulnerable classical certificate authentication was observed. A sufficiently capable quantum attacker could enable impersonation; plan migration of certificate authentication and clients.",
                _ => " Certificate authentication quantum resistance is unknown; inspect the full certificate chain and handshake signatures.",
            };
            Finding {
                target: endpoint.label(),
                probe: probe.into(),
                status: Status::Observed,
                priority: if is_hybrid
                    && trust_status != Some("untrusted")
                    && auth_risk != Some("quantum_vulnerable")
                {
                    Priority::Review
                } else {
                    Priority::High
                },
                evidence,
                recommendation: format!(
                    "{recommendation}{auth_recommendation}{trust_recommendation}"
                ),
            }
        }
        Ok(Err(err)) => Finding::unknown(endpoint.label(), probe, format!("{err:#}")),
        Err(_) => Finding::unknown(endpoint.label(), probe, "operation timed out"),
    }
}

async fn connect(
    endpoint: &Endpoint,
    hybrid: bool,
    trust: &TrustConfig,
) -> Result<BTreeMap<String, String>> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if hybrid {
        provider
            .kx_groups
            .retain(|group| format!("{:?}", group.name()) == "X25519MLKEM768");
        if provider.kx_groups.is_empty() {
            return Err(anyhow!("scanner does not provide X25519MLKEM768"));
        }
    }
    let provider = Arc::new(provider);
    let result = Arc::new(Mutex::new(None));
    let verifier = Arc::new(InventoryVerifier {
        provider: provider.clone(),
        trust: trust.clone(),
        result: result.clone(),
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    let name = ServerName::try_from(endpoint.host.clone()).context("invalid TLS server name")?;
    let socket = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .context("connect to TLS endpoint")?;
    let stream = TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .context("TLS handshake failed")?;
    let connection = stream.get_ref().1;
    let mut evidence = BTreeMap::new();
    evidence.insert(
        "protocol".into(),
        format!(
            "{:?}",
            connection
                .protocol_version()
                .context("missing TLS version")?
        ),
    );
    evidence.insert(
        "cipher_suite".into(),
        format!(
            "{:?}",
            connection
                .negotiated_cipher_suite()
                .context("missing cipher suite")?
                .suite()
        ),
    );
    let group = connection
        .negotiated_key_exchange_group()
        .context("missing negotiated key exchange group")?;
    evidence.insert("key_exchange".into(), format!("{:?}", group.name()));
    let certificates = connection
        .peer_certificates()
        .context("server sent no certificate")?;
    let leaf = certificates
        .first()
        .context("server sent an empty certificate chain")?;
    let (_, cert) = parse_x509_certificate(leaf.as_ref())
        .map_err(|err| anyhow!("cannot parse leaf certificate: {err}"))?;
    evidence.insert("certificate_subject".into(), cert.subject().to_string());
    evidence.insert("certificate_issuer".into(), cert.issuer().to_string());
    evidence.insert(
        "certificate_not_after".into(),
        cert.validity().not_after.to_string(),
    );
    match cert
        .validity()
        .not_after
        .to_datetime()
        .format(&time::format_description::well_known::Rfc3339)
    {
        Ok(value) => {
            evidence.insert("certificate_not_after_rfc3339".into(), value);
        }
        Err(err) => {
            evidence.insert("certificate_not_after_format_error".into(), err.to_string());
        }
    }
    let public_key_oid = cert.public_key().algorithm.algorithm.to_id_string();
    let signature_oid = cert.signature_algorithm.algorithm.to_id_string();
    let public_key_risk = quantum_risk(&public_key_oid);
    let signature_risk = quantum_risk(&signature_oid);
    evidence.insert(
        "certificate_public_key_quantum_risk".into(),
        public_key_risk.into(),
    );
    evidence.insert(
        "certificate_issuer_signature_quantum_risk".into(),
        signature_risk.into(),
    );
    evidence.insert(
        "leaf_certificate_authentication_quantum_risk".into(),
        leaf_authentication_risk(public_key_risk, signature_risk).into(),
    );
    evidence.insert(
        "certificate_public_key_algorithm".into(),
        algorithm_name(&public_key_oid).into(),
    );
    evidence.insert(
        "certificate_public_key_algorithm_oid".into(),
        public_key_oid,
    );
    evidence.insert(
        "certificate_signature_algorithm".into(),
        algorithm_name(&signature_oid).into(),
    );
    evidence.insert("certificate_signature_algorithm_oid".into(), signature_oid);
    evidence.insert(
        "certificate_chain_length".into(),
        certificates.len().to_string(),
    );
    let trust_result = result
        .lock()
        .map_err(|_| anyhow!("certificate verification result lock poisoned"))?
        .take()
        .context("certificate verification did not run")?;
    evidence.insert("certificate_trust".into(), trust_result.status.into());
    evidence.insert("certificate_trust_detail".into(), trust_result.detail);
    Ok(evidence)
}

fn quantum_risk(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.1"
        | "1.2.840.113549.1.1.5"
        | "1.2.840.113549.1.1.10"
        | "1.2.840.113549.1.1.11"
        | "1.2.840.113549.1.1.12"
        | "1.2.840.113549.1.1.13"
        | "1.2.840.10045.2.1"
        | "1.2.840.10045.4.1"
        | "1.2.840.10045.4.3.2"
        | "1.2.840.10045.4.3.3"
        | "1.2.840.10045.4.3.4"
        | "1.3.101.112"
        | "1.3.101.113" => "quantum_vulnerable",
        "2.16.840.1.101.3.4.3.17" | "2.16.840.1.101.3.4.3.18" | "2.16.840.1.101.3.4.3.19" => {
            "post_quantum_algorithm"
        }
        _ => "unknown",
    }
}

fn leaf_authentication_risk(public_key_risk: &str, signature_risk: &str) -> &'static str {
    if public_key_risk == "quantum_vulnerable" || signature_risk == "quantum_vulnerable" {
        "quantum_vulnerable"
    } else {
        "unknown"
    }
}

fn algorithm_name(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.113549.1.1.5" => "SHA-1 with RSA",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.113549.1.1.11" => "SHA-256 with RSA",
        "1.2.840.113549.1.1.12" => "SHA-384 with RSA",
        "1.2.840.113549.1.1.13" => "SHA-512 with RSA",
        "1.2.840.10045.2.1" => "EC public key",
        "1.2.840.10045.4.1" => "ECDSA with SHA-1",
        "1.2.840.10045.4.3.2" => "ECDSA with SHA-256",
        "1.2.840.10045.4.3.3" => "ECDSA with SHA-384",
        "1.2.840.10045.4.3.4" => "ECDSA with SHA-512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ => "unrecognized; inspect the OID",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn trust_certificate(cert: CertificateDer<'static>) -> TrustConfig {
        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        TrustConfig::Available(
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .unwrap(),
        )
    }

    #[tokio::test]
    async fn reports_trust_for_real_and_hybrid_handshakes() {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let trusted = trust_certificate(cert.der().clone());
        let unrelated = rcgen::generate_simple_self_signed(vec!["other.example".into()]).unwrap();
        let untrusted = trust_certificate(unrelated.cert.der().clone());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(config));
            for _ in 0..5 {
                let (stream, _) = listener.accept().await.unwrap();
                acceptor.accept(stream).await.unwrap();
            }
        });
        let endpoint = Endpoint {
            host: "localhost".into(),
            port,
        };
        let normal = scan(&endpoint, Duration::from_secs(5), false, &trusted).await;
        assert!(matches!(normal.status, Status::Observed));
        assert_eq!(normal.evidence["certificate_trust"], "trusted");
        assert!(normal
            .evidence
            .contains_key("certificate_public_key_algorithm_oid"));
        assert_eq!(
            normal.evidence["certificate_public_key_algorithm"],
            "EC public key"
        );
        let hybrid = scan(&endpoint, Duration::from_secs(5), true, &trusted).await;
        assert!(matches!(hybrid.status, Status::Observed));
        assert_eq!(hybrid.evidence["key_exchange"], "X25519MLKEM768");
        assert_eq!(hybrid.evidence["certificate_trust"], "trusted");
        assert_eq!(
            hybrid.evidence["leaf_certificate_authentication_quantum_risk"],
            "quantum_vulnerable"
        );
        assert_eq!(
            hybrid.evidence["certificate_public_key_quantum_risk"],
            "quantum_vulnerable"
        );
        assert_eq!(
            hybrid.evidence["certificate_issuer_signature_quantum_risk"],
            "quantum_vulnerable"
        );
        assert!(matches!(hybrid.priority, Priority::High));
        assert!(hybrid.recommendation.contains("impersonation"));
        let invalid_chain = scan(&endpoint, Duration::from_secs(5), false, &untrusted).await;
        assert_eq!(invalid_chain.evidence["certificate_trust"], "untrusted");
        assert!(invalid_chain.recommendation.contains("Investigate"));
        let wrong_name = Endpoint {
            host: "127.0.0.1".into(),
            port,
        };
        let invalid_name = scan(&wrong_name, Duration::from_secs(5), false, &trusted).await;
        assert_eq!(invalid_name.evidence["certificate_trust"], "untrusted");
        let unavailable = TrustConfig::Unavailable("trust store unavailable".into());
        let unknown = scan(&endpoint, Duration::from_secs(5), false, &unavailable).await;
        assert_eq!(unknown.evidence["certificate_trust"], "unknown");
        assert_eq!(
            unknown.evidence["certificate_trust_detail"],
            "trust store unavailable"
        );
        server.await.unwrap();
    }

    #[test]
    fn unknown_or_pqc_leaf_algorithms_do_not_imply_site_safety() {
        let unknown = quantum_risk("1.2.3.4");
        let pqc = quantum_risk("2.16.840.1.101.3.4.3.18");
        assert_eq!(leaf_authentication_risk(unknown, pqc), "unknown");
        assert_eq!(leaf_authentication_risk(pqc, pqc), "unknown");
        assert_eq!(
            leaf_authentication_risk(unknown, quantum_risk("1.2.840.113549.1.1.11")),
            "quantum_vulnerable"
        );
    }

    #[tokio::test]
    async fn unreachable_tls_is_unknown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        drop(listener);
        let trust = TrustConfig::Unavailable("not needed for this test".into());
        let result = scan(&endpoint, Duration::from_secs(1), true, &trust).await;
        assert!(matches!(result.status, Status::Unknown));
        assert!(result.evidence.contains_key("error"));
    }

    #[test]
    fn invalid_ca_file_fails_explicitly() {
        let error = load_trust(Some(PathBuf::from("nonexistent-ca-file.pem"))).unwrap_err();
        assert!(error.to_string().contains("open CA file"));
    }

    #[test]
    fn pem_ca_file_is_usable_for_trust() {
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut random = [0; 8];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!(
            "pqc-discovery-ca-{}-{:x}.pem",
            std::process::id(),
            u64::from_ne_bytes(random)
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(&mut file, generated.cert.pem().as_bytes()).unwrap();
        drop(file);
        let result = load_trust(Some(path.clone()));
        std::fs::remove_file(path).unwrap();
        let TrustConfig::Available(verifier) = result.unwrap() else {
            panic!("PEM trust anchors should be available");
        };
        assert!(verifier
            .verify_server_cert(
                generated.cert.der(),
                &[],
                &ServerName::try_from("localhost").unwrap(),
                &[],
                UnixTime::now(),
            )
            .is_ok());
    }

    #[test]
    fn rejects_expired_certificate() {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        params.not_before = rcgen::date_time_ymd(2000, 1, 1);
        params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let TrustConfig::Available(verifier) = trust_certificate(cert.der().clone()) else {
            panic!("test trust anchor should be available");
        };
        let error = verifier
            .verify_server_cert(
                cert.der(),
                &[],
                &ServerName::try_from("localhost").unwrap(),
                &[],
                UnixTime::now(),
            )
            .unwrap_err();
        assert!(matches!(error, rustls::Error::InvalidCertificate(_)));
    }
}
