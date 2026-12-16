use std::collections::BTreeMap;
use std::io::{self, Write};

use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct Finding {
    pub(crate) target: String,
    pub(crate) probe: String,
    pub(crate) status: Status,
    pub(crate) priority: Priority,
    pub(crate) evidence: BTreeMap<String, String>,
    pub(crate) recommendation: String,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Observed,
    Unknown,
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Priority {
    High,
    Review,
    Informational,
    Unknown,
}

#[derive(Serialize)]
pub(crate) struct Report {
    schema_version: u8,
    pub(crate) limitations: Vec<&'static str>,
    pub(crate) findings: Vec<Finding>,
}

impl Finding {
    pub(crate) fn unknown(target: String, probe: &str, error: impl ToString) -> Self {
        Self {
            target,
            probe: probe.into(),
            status: Status::Unknown,
            priority: Priority::Unknown,
            evidence: BTreeMap::from([("error".into(), error.to_string())]),
            recommendation: "Investigate the probe error; PQC support is unknown.".into(),
        }
    }
}

impl Report {
    pub(crate) fn new(findings: Vec<Finding>) -> Self {
        Self {
            schema_version: 1,
            limitations: vec![
                "Only explicitly requested targets and local tools are assessed.",
                "TLS certificate revocation is not checked; untrusted or unknown identities may be impersonators.",
                "PQC key exchange does not imply PQC authentication or signatures.",
                "Certificate quantum-risk findings cover only the presented leaf and its issuer's signature, not the full site or certificate chain.",
                "Failed probes do not establish that an algorithm is unsupported.",
                "Priorities are preliminary and do not account for data sensitivity or retention.",
            ],
            findings,
        }
    }

    pub(crate) fn write_text(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "PQC discovery report")?;
        for finding in &self.findings {
            let status = match finding.status {
                Status::Observed => "observed",
                Status::Unknown => "unknown",
            };
            let priority = match finding.priority {
                Priority::High => "high",
                Priority::Review => "review",
                Priority::Informational => "informational",
                Priority::Unknown => "unknown",
            };
            writeln!(
                out,
                "\n{} [{}: {}, priority: {}]",
                finding.target, finding.probe, status, priority
            )?;
            for (name, value) in &finding.evidence {
                let safe_value: String = value.chars().flat_map(char::escape_default).collect();
                writeln!(out, "  {name}: {safe_value}")?;
            }
            writeln!(out, "  Recommendation: {}", finding.recommendation)?;
        }
        writeln!(out, "\nLimitations:")?;
        for limitation in &self.limitations {
            writeln!(out, "  - {limitation}")?;
        }
        Ok(())
    }
}
