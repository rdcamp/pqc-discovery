use anyhow::{anyhow, Context, Result};
use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use uuid::Builder;

use crate::report::{Finding, Report, Status};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Cbom {
    bom_format: &'static str,
    spec_version: &'static str,
    serial_number: String,
    version: u8,
    metadata: Metadata,
    components: Vec<Component>,
    properties: Vec<Property>,
}

#[derive(Serialize)]
struct Metadata {
    timestamp: String,
    tools: Tools,
}

#[derive(Serialize)]
struct Tools {
    components: Vec<Tool>,
}

#[derive(Serialize)]
struct Tool {
    #[serde(rename = "type")]
    kind: &'static str,
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Component {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "bom-ref")]
    bom_ref: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    crypto_properties: Option<CryptoProperties>,
    properties: Vec<Property>,
}

#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
struct CryptoProperties {
    asset_type: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    algorithm_properties: Option<AlgorithmProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol_properties: Option<ProtocolProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificate_properties: Option<CertificateProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    related_crypto_material_properties: Option<KeyProperties>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oid: Option<String>,
}

#[derive(Serialize)]
struct AlgorithmProperties {
    primitive: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProtocolProperties {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cipher_suites: Vec<CipherSuite>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    related_cryptographic_assets: Vec<RelatedAsset>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CipherSuite {
    name: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    algorithms: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tls_groups: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertificateProperties {
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_valid_after: Option<String>,
    certificate_format: &'static str,
    related_cryptographic_assets: Vec<RelatedAsset>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyProperties {
    #[serde(rename = "type")]
    kind: &'static str,
    related_cryptographic_assets: Vec<RelatedAsset>,
}

#[derive(Serialize)]
struct RelatedAsset {
    #[serde(rename = "type")]
    kind: &'static str,
    #[serde(rename = "ref")]
    reference: String,
}

#[derive(Serialize)]
struct Property {
    name: String,
    value: String,
}

impl Property {
    fn new(name: &str, value: impl Into<String>) -> Self {
        Self {
            name: format!("pqc-discovery:{name}"),
            value: value.into(),
        }
    }
}

impl Cbom {
    fn add(
        &mut self,
        kind: &'static str,
        name: String,
        crypto_properties: Option<CryptoProperties>,
        properties: Vec<Property>,
    ) -> String {
        let bom_ref = format!("urn:pqc-discovery:component:{}", self.components.len() + 1);
        self.components.push(Component {
            kind,
            bom_ref: bom_ref.clone(),
            name,
            crypto_properties,
            properties,
        });
        bom_ref
    }

    fn add_algorithm(
        &mut self,
        name: &str,
        primitive: Option<&'static str>,
        oid: Option<&str>,
        finding: &Finding,
        observation: &str,
    ) -> String {
        self.add(
            "cryptographic-asset",
            name.into(),
            Some(CryptoProperties {
                asset_type: "algorithm",
                algorithm_properties: primitive.map(|primitive| AlgorithmProperties { primitive }),
                oid: oid.map(str::to_owned),
                ..Default::default()
            }),
            source_properties(finding, observation),
        )
    }

    fn add_tls(&mut self, finding: &Finding) {
        let evidence = &finding.evidence;
        let mut related = Vec::new();
        let mut cipher_algorithms = Vec::new();
        if let Some(suite) = evidence.get("cipher_suite") {
            for (name, primitive) in cipher_algorithms_for(suite) {
                cipher_algorithms.push(self.add_algorithm(
                    name,
                    Some(primitive),
                    None,
                    finding,
                    "negotiated cipher suite",
                ));
            }
        }
        if let Some(group) = evidence.get("key_exchange") {
            let group_ref = self.add_algorithm(group, None, None, finding, "negotiated TLS group");
            related.push(related_asset("algorithm", group_ref));
            if group == "X25519MLKEM768" {
                for (name, primitive) in [("X25519", "key-agree"), ("ML-KEM-768", "kem")] {
                    let reference = self.add_algorithm(
                        name,
                        Some(primitive),
                        None,
                        finding,
                        "part of negotiated hybrid TLS group",
                    );
                    related.push(related_asset("algorithm", reference));
                }
            }
        }
        if let Some(subject) = evidence.get("certificate_subject") {
            let mut cert_related = Vec::new();
            if let Some(name) = evidence.get("certificate_public_key_algorithm") {
                let oid = evidence.get("certificate_public_key_algorithm_oid");
                let algorithm = self.add_algorithm(
                    display_algorithm(name, oid),
                    None,
                    oid.map(String::as_str),
                    finding,
                    "presented leaf certificate public key",
                );
                let key = self.add(
                    "cryptographic-asset",
                    format!("Public key in leaf certificate for {}", finding.target),
                    Some(CryptoProperties {
                        asset_type: "related-crypto-material",
                        related_crypto_material_properties: Some(KeyProperties {
                            kind: "public-key",
                            related_cryptographic_assets: vec![related_asset(
                                "algorithm",
                                algorithm,
                            )],
                        }),
                        ..Default::default()
                    }),
                    source_properties(finding, "presented leaf certificate public key metadata"),
                );
                cert_related.push(related_asset("publicKey", key));
            }
            if let Some(name) = evidence.get("certificate_signature_algorithm") {
                let oid = evidence.get("certificate_signature_algorithm_oid");
                let signature = self.add_algorithm(
                    display_algorithm(name, oid),
                    Some("signature"),
                    oid.map(String::as_str),
                    finding,
                    "issuer signature on presented leaf certificate",
                );
                cert_related.push(related_asset("algorithm", signature));
            }
            let certificate = self.add(
                "cryptographic-asset",
                format!("TLS leaf certificate: {subject}"),
                Some(CryptoProperties {
                    asset_type: "certificate",
                    certificate_properties: Some(CertificateProperties {
                        subject_name: Some(subject.clone()),
                        issuer_name: evidence.get("certificate_issuer").cloned(),
                        not_valid_after: evidence.get("certificate_not_after_rfc3339").cloned(),
                        certificate_format: "X.509",
                        related_cryptographic_assets: cert_related,
                    }),
                    ..Default::default()
                }),
                source_properties(finding, "presented leaf certificate"),
            );
            related.push(related_asset("certificate", certificate));
        }
        let suites = evidence
            .get("cipher_suite")
            .map(|suite| CipherSuite {
                name: cipher_suite_name(suite).to_owned(),
                algorithms: cipher_algorithms,
                tls_groups: evidence.get("key_exchange").cloned().into_iter().collect(),
            })
            .into_iter()
            .collect();
        self.add(
            "cryptographic-asset",
            format!("TLS endpoint {} ({})", finding.target, finding.probe),
            Some(CryptoProperties {
                asset_type: "protocol",
                protocol_properties: Some(ProtocolProperties {
                    kind: "tls",
                    version: evidence.get("protocol").map(|v| tls_version(v).to_owned()),
                    cipher_suites: suites,
                    related_cryptographic_assets: related,
                }),
                ..Default::default()
            }),
            source_properties(finding, "negotiated connection"),
        );
    }

    fn add_ssh(&mut self, finding: &Finding) {
        let mut related = Vec::new();
        for field in ["advertised_key_exchange", "advertised_host_key_algorithms"] {
            if let Some(list) = finding.evidence.get(field) {
                for name in list.split(',').filter(|name| {
                    !name.is_empty()
                        && !name.starts_with("ext-info-")
                        && !name.starts_with("kex-strict-")
                }) {
                    let algorithm = self.add_algorithm(name, None, None, finding, field);
                    related.push(related_asset("algorithm", algorithm));
                    if field == "advertised_key_exchange"
                        && matches!(
                            name,
                            "mlkem768x25519-sha256" | "mlkem768x25519-sha256@openssh.com"
                        )
                    {
                        for (part, primitive) in [("X25519", "key-agree"), ("ML-KEM-768", "kem")] {
                            let reference = self.add_algorithm(
                                part,
                                Some(primitive),
                                None,
                                finding,
                                "part of advertised SSH hybrid key exchange; not negotiated",
                            );
                            related.push(related_asset("algorithm", reference));
                        }
                    }
                }
            }
        }
        let version = finding
            .evidence
            .get("server_identification")
            .and_then(|banner| banner.strip_prefix("SSH-"))
            .and_then(|banner| banner.split('-').next())
            .map(str::to_owned);
        self.add(
            "cryptographic-asset",
            format!("SSH endpoint {}", finding.target),
            Some(CryptoProperties {
                asset_type: "protocol",
                protocol_properties: Some(ProtocolProperties {
                    kind: "ssh",
                    version,
                    cipher_suites: Vec::new(),
                    related_cryptographic_assets: related,
                }),
                ..Default::default()
            }),
            source_properties(finding, "server advertisement; not negotiated"),
        );
    }
}

pub(crate) fn from_report(report: &Report) -> Result<Cbom> {
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|err| anyhow!("generate CBOM serial number: {err}"))?;
    let mut cbom = Cbom {
        bom_format: "CycloneDX",
        spec_version: "1.7",
        serial_number: format!("urn:uuid:{}", Builder::from_random_bytes(random).into_uuid()),
        version: 1,
        metadata: Metadata {
            timestamp: time::OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .context("format CBOM timestamp")?,
            tools: Tools {
                components: vec![Tool {
                    kind: "application",
                    name: env!("CARGO_PKG_NAME"),
                    version: env!("CARGO_PKG_VERSION"),
                }],
            },
        },
        components: Vec::new(),
        properties: vec![Property::new(
            "coverage",
            "Partial point-in-time inventory; private keys, secrets, tokens, non-TLS certificates, IPsec, and application library usage are not inventoried.",
        )],
    };
    for limitation in &report.limitations {
        cbom.properties
            .push(Property::new("limitation", *limitation));
    }
    for finding in &report.findings {
        cbom.properties.push(Property::new(
            "finding",
            serde_json::to_string(finding).context("serialize discovery finding")?,
        ));
        if !matches!(finding.status, Status::Observed) {
            continue;
        }
        match finding.probe.as_str() {
            "tls" | "tls_hybrid" => cbom.add_tls(finding),
            "ssh" => cbom.add_ssh(finding),
            "openssl_version" | "ssh_version" => {
                let name = finding.probe.trim_end_matches("_version");
                let mut properties = source_properties(finding, "local executable version");
                if let Some(version) = finding.evidence.get("version") {
                    properties.push(Property::new("version-output", version));
                }
                cbom.add(
                    "application",
                    format!("{name} executable"),
                    None,
                    properties,
                );
            }
            _ => {}
        }
    }
    Ok(cbom)
}

fn source_properties(finding: &Finding, observation: &str) -> Vec<Property> {
    vec![
        Property::new("target", &finding.target),
        Property::new("probe", &finding.probe),
        Property::new("observation", observation),
    ]
}

fn related_asset(kind: &'static str, reference: String) -> RelatedAsset {
    RelatedAsset { kind, reference }
}

fn display_algorithm<'a>(name: &'a str, oid: Option<&'a String>) -> &'a str {
    if name == "unrecognized; inspect the OID" {
        oid.map_or(name, String::as_str)
    } else {
        name
    }
}

fn tls_version(version: &str) -> &str {
    match version {
        "TLSv1_2" => "1.2",
        "TLSv1_3" => "1.3",
        _ => version,
    }
}

fn cipher_suite_name(suite: &str) -> &str {
    match suite {
        "TLS13_AES_128_GCM_SHA256" => "TLS_AES_128_GCM_SHA256",
        "TLS13_AES_256_GCM_SHA384" => "TLS_AES_256_GCM_SHA384",
        "TLS13_CHACHA20_POLY1305_SHA256" => "TLS_CHACHA20_POLY1305_SHA256",
        _ => suite,
    }
}

fn cipher_algorithms_for(suite: &str) -> &'static [(&'static str, &'static str)] {
    match suite {
        "TLS13_AES_128_GCM_SHA256" => &[("AES-128-GCM", "ae"), ("SHA-256", "hash")],
        "TLS13_AES_256_GCM_SHA384" => &[("AES-256-GCM", "ae"), ("SHA-384", "hash")],
        "TLS13_CHACHA20_POLY1305_SHA256" => &[("ChaCha20-Poly1305", "ae"), ("SHA-256", "hash")],
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashSet};

    use serde_json::Value;

    use super::*;
    use crate::report::Priority;

    fn observed(target: &str, probe: &str, evidence: &[(&str, &str)]) -> Finding {
        Finding {
            target: target.into(),
            probe: probe.into(),
            status: Status::Observed,
            priority: Priority::Review,
            evidence: evidence
                .iter()
                .map(|(key, value)| ((*key).into(), (*value).into()))
                .collect::<BTreeMap<_, _>>(),
            recommendation: "Review".into(),
        }
    }

    #[test]
    fn tls_cbom_maps_observed_assets_and_preserves_failed_probes() {
        let report = Report::new(vec![
            observed(
                "example.com:443",
                "tls",
                &[
                    ("protocol", "TLSv1_3"),
                    ("cipher_suite", "TLS13_AES_256_GCM_SHA384"),
                    ("key_exchange", "X25519MLKEM768"),
                    ("certificate_subject", "CN=example.com"),
                    ("certificate_issuer", "CN=Example CA"),
                    ("certificate_not_after_rfc3339", "2027-01-01T00:00:00Z"),
                    ("certificate_public_key_algorithm", "EC public key"),
                    ("certificate_public_key_algorithm_oid", "1.2.840.10045.2.1"),
                    ("certificate_signature_algorithm", "SHA-256 with RSA"),
                    (
                        "certificate_signature_algorithm_oid",
                        "1.2.840.113549.1.1.11",
                    ),
                ],
            ),
            Finding::unknown("example.com:22".into(), "ssh", "connection refused"),
        ]);
        let result = serde_json::to_value(from_report(&report).unwrap()).unwrap();
        assert_eq!(result["bomFormat"], "CycloneDX");
        assert_eq!(result["specVersion"], "1.7");
        let components = result["components"].as_array().unwrap();
        for name in ["ML-KEM-768", "X25519", "AES-256-GCM", "SHA-384"] {
            assert!(
                components.iter().any(|component| component["name"] == name),
                "{name}"
            );
        }
        let certificate = components
            .iter()
            .find(|component| component["cryptoProperties"]["assetType"] == "certificate")
            .unwrap();
        assert_eq!(
            certificate["cryptoProperties"]["certificateProperties"]["notValidAfter"],
            "2027-01-01T00:00:00Z"
        );
        let protocol = components
            .iter()
            .find(|component| component["cryptoProperties"]["assetType"] == "protocol")
            .unwrap();
        assert_eq!(
            protocol["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]["name"],
            "TLS_AES_256_GCM_SHA384"
        );
        assert_eq!(
            protocol["cryptoProperties"]["protocolProperties"]["version"],
            "1.3"
        );
        let refs: HashSet<_> = components
            .iter()
            .map(|component| component["bom-ref"].as_str().unwrap())
            .collect();
        assert_eq!(refs.len(), components.len());
        for component in components {
            let crypto = &component["cryptoProperties"];
            for block in [
                "protocolProperties",
                "certificateProperties",
                "relatedCryptoMaterialProperties",
            ] {
                if let Some(assets) = crypto[block]["relatedCryptographicAssets"].as_array() {
                    for asset in assets {
                        assert!(refs.contains(asset["ref"].as_str().unwrap()));
                    }
                }
            }
        }
        let properties = result["properties"].as_array().unwrap();
        assert!(properties
            .iter()
            .any(|p| p["name"] == "pqc-discovery:finding"
                && p["value"].as_str().unwrap().contains("connection refused")));
        assert!(!components
            .iter()
            .any(|component| component["name"] == "SSH endpoint example.com:22"));
    }

    #[test]
    fn ssh_advertisements_are_not_claimed_as_negotiated_algorithms() {
        let report = Report::new(vec![observed(
            "example.com:22",
            "ssh",
            &[
                ("server_identification", "SSH-2.0-OpenSSH_9.9"),
                (
                    "advertised_key_exchange",
                    "mlkem768x25519-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com",
                ),
                ("advertised_host_key_algorithms", "ssh-ed25519"),
            ],
        )]);
        let result = serde_json::to_value(from_report(&report).unwrap()).unwrap();
        let components = result["components"].as_array().unwrap();
        assert!(components.iter().any(|c| c["name"] == "curve25519-sha256"));
        let mlkem = components
            .iter()
            .find(|c| c["name"] == "ML-KEM-768")
            .unwrap();
        assert!(mlkem["properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["value"] == "part of advertised SSH hybrid key exchange; not negotiated"));
        assert!(!components.iter().any(|c| c["name"] == "ext-info-s"));
        let protocol = components
            .iter()
            .find(|c| c["name"] == "SSH endpoint example.com:22")
            .unwrap();
        assert_eq!(
            protocol["cryptoProperties"]["protocolProperties"]["version"],
            "2.0"
        );
        assert!(protocol["properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["value"] == "server advertisement; not negotiated"));
    }

    #[test]
    fn local_openssl_is_not_reported_as_an_application_library() {
        let report = Report::new(vec![observed(
            "local",
            "openssl_version",
            &[("version", "OpenSSL 3.0")],
        )]);
        let cbom: Value = serde_json::to_value(from_report(&report).unwrap()).unwrap();
        assert_eq!(cbom["components"][0]["type"], "application");
        assert_eq!(cbom["components"][0]["name"], "openssl executable");
    }
}
