mod cbom;
mod inventory;
mod mcp;
mod report;
mod ssh;
mod targets;
mod tls;

use std::io::{self, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use serde::Serialize;

use report::{Finding, Report};

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Serve TLS and SSH scan tools over MCP using standard input and output.
    #[arg(long, conflicts_with_all = ["tls", "ssh", "targets", "nmap_xml", "max_targets", "local", "ca_file", "timeout", "delay_ms", "format", "fail_on"])]
    mcp: bool,
    /// TLS endpoints, as hostname:port or [IPv6]:port. Repeat for multiple targets.
    #[arg(long, value_name = "HOST:PORT")]
    tls: Vec<String>,
    /// SSH endpoints, as hostname:port or [IPv6]:port. Repeat for multiple targets.
    #[arg(long, value_name = "HOST:PORT")]
    ssh: Vec<String>,
    /// Read lines of `tls HOST:PORT` or `ssh HOST:PORT`; use - for stdin.
    #[arg(long, value_name = "FILE")]
    targets: Vec<PathBuf>,
    /// Import open TCP SSH and TLS services from Nmap XML; use - for stdin.
    #[arg(long, value_name = "FILE")]
    nmap_xml: Vec<PathBuf>,
    /// Maximum number of unique protocol/host/port targets after expansion.
    #[arg(long, default_value_t = 256, value_parser = clap::value_parser!(u64).range(1..=65_536))]
    max_targets: u64,
    /// Inspect tools and SSH server configuration on this machine.
    #[arg(long)]
    local: bool,
    /// Use only certificates in this PEM file as TLS trust anchors.
    #[arg(long, value_name = "PEM_FILE")]
    ca_file: Option<PathBuf>,
    /// Timeout in seconds for each individual operation.
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout: u64,
    /// Minimum delay in milliseconds between remote connections.
    #[arg(long, default_value_t = 250, value_parser = clap::value_parser!(u64).range(1..=60_000))]
    delay_ms: u64,
    /// Report format.
    #[arg(long, value_enum, default_value_t = Format::Text)]
    format: Format,
    /// Exit with code 1 for high-priority findings or unknown results.
    #[arg(long, value_enum)]
    fail_on: Option<PolicyGate>,
}

#[derive(Clone, Copy, ValueEnum)]
enum PolicyGate {
    High,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
    Cbom,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
struct Endpoint {
    host: String,
    port: u16,
}

impl std::str::FromStr for Endpoint {
    type Err = String;

    fn from_str(value: &str) -> std::result::Result<Self, Self::Err> {
        let (host, port) = value
            .rsplit_once(':')
            .ok_or("expected hostname:port or [IPv6]:port")?;
        let host = if host.starts_with('[') && host.ends_with(']') {
            let inner = &host[1..host.len() - 1];
            if !matches!(inner.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
                return Err("brackets require a valid IPv6 address".into());
            }
            inner
        } else {
            if host.is_empty()
                || host.contains(':')
                || host.starts_with('-')
                || host.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err("invalid host; IPv6 addresses must be bracketed".into());
            }
            host
        };
        let port = port
            .parse::<u16>()
            .map_err(|_| "port must be a number from 1 to 65535")?;
        if port == 0 {
            return Err("port must be a number from 1 to 65535".into());
        }
        Ok(Self {
            host: host.into(),
            port,
        })
    }
}

impl Endpoint {
    fn label(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[tokio::main]
async fn main() -> Result<std::process::ExitCode> {
    let args = Args::parse();
    if args.mcp {
        mcp::serve().await?;
        return Ok(std::process::ExitCode::SUCCESS);
    }
    let targets = targets::collect(
        &args.tls,
        &args.ssh,
        &args.targets,
        &args.nmap_xml,
        usize::try_from(args.max_targets).context("target limit does not fit this platform")?,
    )?;
    if targets.tls.is_empty() && targets.ssh.is_empty() && !args.local {
        bail!("no targets found; specify --tls, --ssh, --targets, --nmap-xml, or --local");
    }
    if args.ca_file.is_some() && targets.tls.is_empty() {
        bail!("--ca-file requires at least one TLS target");
    }
    let timeout = Duration::from_secs(args.timeout);
    let delay = Duration::from_millis(args.delay_ms);
    let mut findings: Vec<Finding> = Vec::new();
    let mut first_connection = true;
    let trust = if targets.tls.is_empty() {
        None
    } else {
        Some(
            tokio::task::spawn_blocking(move || tls::load_trust(args.ca_file))
                .await
                .context("TLS trust-store loading task failed")??,
        )
    };

    for endpoint in &targets.tls {
        for hybrid in [false, true] {
            if !first_connection {
                tokio::time::sleep(delay).await;
            }
            first_connection = false;
            findings.push(
                tls::scan(
                    endpoint,
                    timeout,
                    hybrid,
                    trust.as_ref().context("missing TLS trust configuration")?,
                )
                .await,
            );
        }
    }
    for endpoint in &targets.ssh {
        if !first_connection {
            tokio::time::sleep(delay).await;
        }
        first_connection = false;
        findings.push(ssh::scan(endpoint, timeout).await);
    }
    if args.local {
        findings.extend(inventory::collect(timeout).await);
    }

    let mut report = Report::new(findings);
    if !args.nmap_xml.is_empty() {
        report.limitations.push("Nmap imports include only open TCP services identified as SSH or TLS; other services are skipped.");
    }
    let stdout = io::stdout();
    let mut output = stdout.lock();
    match args.format {
        Format::Json => {
            serde_json::to_writer_pretty(&mut output, &report).context("write JSON report")?;
            writeln!(output)?;
        }
        Format::Text => report.write_text(&mut output)?,
        Format::Cbom => {
            let cbom = cbom::from_report(&report)?;
            serde_json::to_writer_pretty(&mut output, &cbom).context("write CycloneDX CBOM")?;
            writeln!(output)?;
        }
    }
    output.flush().context("flush report")?;
    if args.fail_on.is_some() && report.fails_high_gate() {
        Ok(std::process::ExitCode::FAILURE)
    } else {
        Ok(std::process::ExitCode::SUCCESS)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_and_bracketed_ipv6_endpoints() {
        assert_eq!("example.com:443".parse::<Endpoint>().unwrap().port, 443);
        assert_eq!("[::1]:22".parse::<Endpoint>().unwrap().host, "::1");
    }

    #[test]
    fn rejects_invalid_endpoints() {
        for value in ["::1:22", "host:0", "[nope]:22", "host", "-x:22", "host:abc"] {
            assert!(value.parse::<Endpoint>().is_err(), "{value}");
        }
    }
}
