use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use std::str::FromStr;

use anyhow::{anyhow, bail, Context, Result};
use ipnet::IpNet;
use quick_xml::events::Event;
use serde::Deserialize;

use crate::Endpoint;

const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
enum Protocol {
    Tls,
    Ssh,
}

pub(crate) struct Targets {
    pub(crate) tls: Vec<Endpoint>,
    pub(crate) ssh: Vec<Endpoint>,
    seen: HashSet<(Protocol, Endpoint)>,
    limit: usize,
}

#[derive(Deserialize)]
#[serde(rename = "nmaprun")]
struct NmapRun {
    #[serde(default)]
    host: Vec<NmapHost>,
}

#[derive(Deserialize)]
struct NmapHost {
    status: NmapState,
    #[serde(default)]
    address: Vec<NmapAddress>,
    ports: Option<NmapPorts>,
}

#[derive(Deserialize)]
struct NmapState {
    #[serde(rename = "@state")]
    state: String,
}

#[derive(Deserialize)]
struct NmapAddress {
    #[serde(rename = "@addr")]
    address: String,
    #[serde(rename = "@addrtype")]
    kind: String,
}

#[derive(Deserialize)]
struct NmapPorts {
    #[serde(default)]
    port: Vec<NmapPort>,
}

#[derive(Deserialize)]
struct NmapPort {
    #[serde(rename = "@protocol")]
    protocol: String,
    #[serde(rename = "@portid")]
    port: u16,
    state: NmapState,
    service: Option<NmapService>,
}

#[derive(Deserialize)]
struct NmapService {
    #[serde(rename = "@name")]
    name: Option<String>,
    #[serde(rename = "@tunnel")]
    tunnel: Option<String>,
}

impl Targets {
    fn new(limit: usize) -> Self {
        Self {
            tls: Vec::new(),
            ssh: Vec::new(),
            seen: HashSet::new(),
            limit,
        }
    }

    fn add(&mut self, protocol: Protocol, endpoint: Endpoint) -> Result<()> {
        if self.seen.contains(&(protocol, endpoint.clone())) {
            return Ok(());
        }
        if self.seen.len() >= self.limit {
            bail!(
                "target limit of {} exceeded; increase --max-targets deliberately",
                self.limit
            );
        }
        self.seen.insert((protocol, endpoint.clone()));
        match protocol {
            Protocol::Tls => self.tls.push(endpoint),
            Protocol::Ssh => self.ssh.push(endpoint),
        }
        Ok(())
    }

    fn add_spec(&mut self, protocol: Protocol, spec: &str) -> Result<()> {
        let (host, port) = spec
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("expected HOST:PORT"))?;
        if !host.contains('/') {
            return self.add(
                protocol,
                spec.parse().map_err(|err: String| anyhow!("{err}"))?,
            );
        }
        let bracketed = host.starts_with('[') && host.ends_with(']');
        let network = if bracketed {
            &host[1..host.len() - 1]
        } else {
            host
        };
        let network = IpNet::from_str(network).context("invalid CIDR network")?;
        if bracketed != matches!(network, IpNet::V6(_)) {
            bail!("IPv6 CIDRs must be bracketed; IPv4 CIDRs must not be bracketed");
        }
        let port = port.parse::<u16>().context("invalid port")?;
        if port == 0 {
            bail!("port must be a number from 1 to 65535");
        }
        match network {
            IpNet::V4(network) => {
                let count = 1u64 << (32 - network.prefix_len());
                let (start, end) = if network.prefix_len() <= 30 {
                    (1, count - 1)
                } else {
                    (0, count)
                };
                if end - start > self.limit as u64 {
                    bail!("CIDR expands beyond the {} target limit", self.limit);
                }
                let base = u32::from(network.network());
                for offset in start..end {
                    self.add(
                        protocol,
                        Endpoint {
                            host: Ipv4Addr::from(base + offset as u32).to_string(),
                            port,
                        },
                    )?;
                }
            }
            IpNet::V6(network) => {
                let count = 1u128
                    .checked_shl(u32::from(128 - network.prefix_len()))
                    .ok_or_else(|| {
                        anyhow!("CIDR expands beyond the {} target limit", self.limit)
                    })?;
                if count > self.limit as u128 {
                    bail!("CIDR expands beyond the {} target limit", self.limit);
                }
                let base = u128::from(network.network());
                for offset in 0..count {
                    self.add(
                        protocol,
                        Endpoint {
                            host: Ipv6Addr::from(base + offset).to_string(),
                            port,
                        },
                    )?;
                }
            }
        }
        Ok(())
    }

    fn add_target_text(&mut self, text: &str, source: &str) -> Result<()> {
        let mut entries = 0;
        for (index, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let mut fields = line.split_whitespace();
            let protocol = match fields.next() {
                Some("tls") => Protocol::Tls,
                Some("ssh") => Protocol::Ssh,
                _ => bail!("{source}:{}: expected tls or ssh", index + 1),
            };
            let spec = fields
                .next()
                .with_context(|| format!("{source}:{}: missing target", index + 1))?;
            if fields.next().is_some() {
                bail!(
                    "{source}:{}: expected exactly a protocol and target",
                    index + 1
                );
            }
            self.add_spec(protocol, spec)
                .with_context(|| format!("{source}:{}", index + 1))?;
            entries += 1;
        }
        if entries == 0 {
            bail!("target input {source} contains no targets");
        }
        Ok(())
    }

    fn add_nmap(&mut self, text: &str, source: &str) -> Result<()> {
        let mut reader = quick_xml::Reader::from_str(text);
        reader.config_mut().trim_text(true);
        loop {
            match reader
                .read_event()
                .with_context(|| format!("read Nmap XML from {source}"))?
            {
                Event::Start(root) | Event::Empty(root) if root.name().as_ref() == b"nmaprun" => {
                    break
                }
                Event::Decl(_) | Event::Comment(_) | Event::DocType(_) | Event::PI(_) => {}
                Event::Text(text) if text.as_ref().is_empty() => {}
                _ => bail!("Nmap XML from {source} must have an nmaprun root"),
            }
        }
        let run: NmapRun = quick_xml::de::from_str(text)
            .with_context(|| format!("parse Nmap XML from {source}"))?;
        let mut services = 0;
        for host in run.host {
            if host.status.state != "up" {
                continue;
            }
            let mut addresses = Vec::new();
            for address in host.address {
                if matches!(address.kind.as_str(), "ipv4" | "ipv6") {
                    let ip = address
                        .address
                        .parse::<IpAddr>()
                        .with_context(|| format!("invalid Nmap IP address in {source}"))?;
                    if (address.kind == "ipv4") != ip.is_ipv4() {
                        bail!("Nmap address type does not match IP address in {source}");
                    }
                    addresses.push(ip);
                }
            }
            if let Some(ports) = host.ports {
                for port in ports.port {
                    if port.protocol != "tcp" || port.state.state != "open" {
                        continue;
                    }
                    let Some(service) = port.service else {
                        continue;
                    };
                    let protocol = if service.name.as_deref() == Some("ssh") {
                        Some(Protocol::Ssh)
                    } else if service.tunnel.as_deref() == Some("ssl")
                        || matches!(service.name.as_deref(), Some("https" | "https-alt" | "ssl"))
                    {
                        Some(Protocol::Tls)
                    } else {
                        None
                    };
                    if let Some(protocol) = protocol {
                        if port.port == 0 || addresses.is_empty() {
                            bail!("open Nmap service in {source} has no valid IP address or port");
                        }
                        for address in &addresses {
                            self.add(
                                protocol,
                                Endpoint {
                                    host: address.to_string(),
                                    port: port.port,
                                },
                            )?;
                        }
                        services += 1;
                    }
                }
            }
        }
        if services == 0 {
            bail!("Nmap XML from {source} contains no recognized open TCP SSH or TLS services");
        }
        Ok(())
    }
}

pub(crate) fn collect(
    tls: &[String],
    ssh: &[String],
    target_files: &[PathBuf],
    nmap_files: &[PathBuf],
    limit: usize,
) -> Result<Targets> {
    let stdin_count = target_files
        .iter()
        .chain(nmap_files)
        .filter(|path| path.as_os_str() == "-")
        .count();
    if stdin_count > 1 {
        bail!("stdin can only be used by one --targets or --nmap-xml input");
    }
    let mut targets = Targets::new(limit);
    for spec in tls {
        targets
            .add_spec(Protocol::Tls, spec)
            .with_context(|| format!("invalid --tls target {spec}"))?;
    }
    for spec in ssh {
        targets
            .add_spec(Protocol::Ssh, spec)
            .with_context(|| format!("invalid --ssh target {spec}"))?;
    }
    for path in target_files {
        let text = read_input(path)?;
        targets.add_target_text(&text, &path.display().to_string())?;
    }
    for path in nmap_files {
        let text = read_input(path)?;
        targets.add_nmap(&text, &path.display().to_string())?;
    }
    Ok(targets)
}

fn read_input(path: &PathBuf) -> Result<String> {
    let reader: Box<dyn Read> = if path.as_os_str() == "-" {
        Box::new(io::stdin())
    } else {
        Box::new(File::open(path).with_context(|| format!("open input {}", path.display()))?)
    };
    let mut bytes = Vec::new();
    reader
        .take(MAX_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read input {}", path.display()))?;
    if bytes.len() as u64 > MAX_INPUT_BYTES {
        bail!("input {} exceeds the 16 MiB limit", path.display());
    }
    String::from_utf8(bytes).with_context(|| format!("input {} is not UTF-8", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_cidrs_and_deduplicates_targets_by_protocol() {
        let mut targets = Targets::new(8);
        targets.add_target_text(
                "# authorized targets\ntls 192.0.2.0/30:443\ntls 192.0.2.1:443\nssh 192.0.2.1:22\ntls [2001:db8::/127]:443\n",
                "fixture",
            ).unwrap();
        assert_eq!(
            targets
                .tls
                .iter()
                .map(|x| x.host.as_str())
                .collect::<Vec<_>>(),
            ["192.0.2.1", "192.0.2.2", "2001:db8::", "2001:db8::1"]
        );
        assert_eq!(targets.ssh.len(), 1);
    }

    #[test]
    fn rejects_large_networks_and_malformed_lines_before_scanning() {
        let mut targets = Targets::new(4);
        assert!(targets.add_spec(Protocol::Tls, "192.0.2.0/24:443").is_err());
        assert!(targets.add_spec(Protocol::Tls, "[::/0]:443").is_err());
        assert!(targets
            .add_target_text("https example.com:443", "fixture")
            .is_err());
        assert!(targets.tls.is_empty());
    }

    #[test]
    fn rejects_expansion_past_total_target_limit() {
        let mut targets = Targets::new(2);
        targets.add_spec(Protocol::Tls, "example.com:443").unwrap();
        let error = targets
            .add_spec(Protocol::Ssh, "192.0.2.0/30:22")
            .unwrap_err();
        assert!(error.to_string().contains("target limit"));
    }

    #[test]
    fn imports_only_open_identified_tcp_services_from_nmap() {
        let xml = r#"<?xml version="1.0"?>
    <!DOCTYPE nmaprun>
    <nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
    <ports>
    <port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port>
    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
    <port protocol="tcp" portid="8443"><state state="open"/><service name="http" tunnel="ssl"/></port>
    <port protocol="tcp" portid="444"><state state="closed"/><service name="https"/></port>
    <port protocol="udp" portid="22"><state state="open"/><service name="ssh"/></port>
    <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>
    </ports></host></nmaprun>"#;
        let mut targets = Targets::new(10);
        targets.add_nmap(xml, "fixture").unwrap();
        assert_eq!(
            targets.tls.iter().map(|x| x.port).collect::<Vec<_>>(),
            [443, 8443]
        );
        assert_eq!(targets.ssh.iter().map(|x| x.port).collect::<Vec<_>>(), [22]);
        assert!(targets.tls.iter().all(|x| x.host == "192.0.2.10"));
    }

    #[test]
    fn rejects_non_nmap_xml() {
        let mut targets = Targets::new(10);
        assert!(targets.add_nmap("<something/>", "fixture").is_err());
        assert!(targets.add_nmap("<nmaprun/>", "fixture").is_err());
        assert!(targets
            .add_target_text("# no targets\n", "fixture")
            .is_err());
    }

    #[test]
    fn rejects_external_entities_in_nmap_input() {
        let xml = r#"<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///nonexistent-pqc-test">]>
<nmaprun><host><status state="up"/><address addr="&xxe;" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports>
</host></nmaprun>"#;
        let mut targets = Targets::new(10);
        assert!(targets.add_nmap(xml, "fixture").is_err());
    }
}
