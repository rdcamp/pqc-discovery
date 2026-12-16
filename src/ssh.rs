use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::report::{Finding, Priority, Status};
use crate::Endpoint;

const MAX_PACKET: usize = 35_000;

pub(crate) async fn scan(endpoint: &Endpoint, timeout: Duration) -> Finding {
    match tokio::time::timeout(timeout, exchange(endpoint)).await {
        Ok(Ok((banner, kex, host_keys))) => {
            let hybrid = kex.iter().any(|name| is_hybrid(name));
            let recommendation = if hybrid {
                "A hybrid key-exchange algorithm was advertised. Verify client negotiation and assess host-key signatures separately."
            } else {
                "No recognized hybrid key exchange was advertised. Check server and client upgrade options, especially for long-lived sensitive data."
            };
            Finding {
                target: endpoint.label(),
                probe: "ssh".into(),
                status: Status::Observed,
                priority: if hybrid {
                    Priority::Review
                } else {
                    Priority::High
                },
                evidence: BTreeMap::from([
                    ("server_identification".into(), banner),
                    ("advertised_key_exchange".into(), kex.join(",")),
                    ("advertised_host_key_algorithms".into(), host_keys.join(",")),
                    ("recognized_hybrid_advertised".into(), hybrid.to_string()),
                ]),
                recommendation: recommendation.into(),
            }
        }
        Ok(Err(err)) => Finding::unknown(endpoint.label(), "ssh", format!("{err:#}")),
        Err(_) => Finding::unknown(endpoint.label(), "ssh", "operation timed out"),
    }
}

fn is_hybrid(name: &str) -> bool {
    matches!(
        name,
        "mlkem768x25519-sha256"
            | "mlkem768x25519-sha256@openssh.com"
            | "sntrup761x25519-sha512"
            | "sntrup761x25519-sha512@openssh.com"
    )
}

async fn exchange(endpoint: &Endpoint) -> Result<(String, Vec<String>, Vec<String>)> {
    let mut socket = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .context("connect to SSH endpoint")?;
    socket.write_all(b"SSH-2.0-pqc-discovery_0.1\r\n").await?;
    let mut banner = None;
    for _ in 0..50 {
        let line = read_line(&mut socket).await?;
        if line.starts_with("SSH-") {
            if !line.starts_with("SSH-2.0-") && !line.starts_with("SSH-1.99-") {
                bail!("server does not advertise SSH 2.0");
            }
            banner = Some(line);
            break;
        }
    }
    let banner = banner.context("SSH identification not found")?;
    socket.write_all(&client_kexinit()?).await?;
    let packet_len = socket.read_u32().await? as usize;
    if !(6..=MAX_PACKET).contains(&packet_len) {
        bail!("invalid SSH packet length: {packet_len}");
    }
    let mut packet = vec![0; packet_len];
    socket.read_exact(&mut packet).await?;
    let padding = packet[0] as usize;
    if padding < 4 || padding + 1 >= packet.len() {
        bail!("invalid SSH packet padding");
    }
    let payload = &packet[1..packet.len() - padding];
    let (kex, host_keys) = parse_kexinit(payload)?;
    Ok((banner, kex, host_keys))
}

async fn read_line(reader: &mut (impl AsyncRead + Unpin)) -> Result<String> {
    let mut bytes = Vec::new();
    loop {
        let byte = reader.read_u8().await.context("read SSH identification")?;
        if byte == b'\n' {
            break;
        }
        if bytes.len() >= 255 {
            bail!("SSH identification line too long");
        }
        bytes.push(byte);
    }
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    if bytes.iter().any(|byte| !(32..=126).contains(byte)) {
        bail!("SSH identification contains non-printable characters");
    }
    String::from_utf8(bytes).context("SSH identification is not UTF-8")
}

fn client_kexinit() -> Result<Vec<u8>> {
    let mut payload = vec![20];
    let mut cookie = [0; 16];
    getrandom::fill(&mut cookie).map_err(|err| anyhow!("random cookie: {err}"))?;
    payload.extend_from_slice(&cookie);
    for names in [
        "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
        "ssh-ed25519,rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256",
        "aes128-ctr,aes256-ctr",
        "aes128-ctr,aes256-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        payload.extend_from_slice(&(names.len() as u32).to_be_bytes());
        payload.extend_from_slice(names.as_bytes());
    }
    payload.extend_from_slice(&[0; 5]);
    let padding = 4 + (8 - ((4 + 1 + payload.len() + 4) % 8)) % 8;
    let packet_len = 1 + payload.len() + padding;
    let mut packet = (packet_len as u32).to_be_bytes().to_vec();
    packet.push(padding as u8);
    packet.extend_from_slice(&payload);
    let mut pad = vec![0; padding];
    getrandom::fill(&mut pad).map_err(|err| anyhow!("random padding: {err}"))?;
    packet.extend_from_slice(&pad);
    Ok(packet)
}

fn parse_kexinit(payload: &[u8]) -> Result<(Vec<String>, Vec<String>)> {
    if payload.len() < 17 || payload[0] != 20 {
        bail!("expected SSH_MSG_KEXINIT");
    }
    let mut rest = &payload[17..];
    let kex = read_name_list(&mut rest)?;
    let host_keys = read_name_list(&mut rest)?;
    if kex.is_empty() || host_keys.is_empty() {
        bail!("SSH key exchange or host key algorithm list is empty");
    }
    for index in 0..8 {
        let names = read_name_list(&mut rest)?;
        if index < 6 && names.is_empty() {
            bail!("required SSH algorithm list is empty");
        }
    }
    if rest.len() != 5 || rest[0] > 1 || rest[1..] != [0; 4] {
        bail!("invalid SSH KEXINIT trailer");
    }
    Ok((kex, host_keys))
}

fn read_name_list(input: &mut &[u8]) -> Result<Vec<String>> {
    if input.len() < 4 {
        bail!("truncated SSH name-list length");
    }
    let len = u32::from_be_bytes(input[..4].try_into()?) as usize;
    *input = &input[4..];
    if len > input.len() {
        bail!("truncated SSH name-list");
    }
    let names = std::str::from_utf8(&input[..len]).context("invalid SSH name-list")?;
    *input = &input[len..];
    if names.is_empty() {
        return Ok(Vec::new());
    }
    if names.split(',').any(str::is_empty) || names.bytes().any(|byte| !(33..=126).contains(&byte))
    {
        bail!("invalid SSH algorithm name");
    }
    Ok(names.split(',').map(str::to_owned).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn parses_advertised_algorithms_from_client_packet() {
        let packet = client_kexinit().unwrap();
        let pad = packet[4] as usize;
        let (kex, keys) = parse_kexinit(&packet[5..packet.len() - pad]).unwrap();
        assert!(kex.iter().any(|s| is_hybrid(s)));
        assert!(keys.contains(&"ssh-ed25519".to_string()));
    }

    #[test]
    fn rejects_truncated_and_invalid_packets() {
        assert!(parse_kexinit(&[20; 18]).is_err());
        let mut bad = &b"\0\0\0\x06abc"[..];
        assert!(read_name_list(&mut bad).is_err());
    }

    #[tokio::test]
    async fn scans_server_advertisement_without_authentication() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let client_banner = read_line(&mut stream).await.unwrap();
            assert!(client_banner.starts_with("SSH-2.0-"));
            stream.write_all(b"SSH-2.0-test\r\n").await.unwrap();
            let length = stream.read_u32().await.unwrap() as usize;
            let mut client_packet = vec![0; length];
            stream.read_exact(&mut client_packet).await.unwrap();
            stream.write_all(&client_kexinit().unwrap()).await.unwrap();
        });
        let endpoint = Endpoint {
            host: "127.0.0.1".into(),
            port,
        };
        let result = scan(&endpoint, Duration::from_secs(5)).await;
        assert!(matches!(result.status, Status::Observed));
        assert_eq!(result.evidence["recognized_hybrid_advertised"], "true");
        assert!(result.evidence["advertised_host_key_algorithms"].contains("ssh-ed25519"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_ssh_is_reported_as_unknown() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = Endpoint {
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
        };
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });
        let result = scan(&endpoint, Duration::from_millis(10)).await;
        assert!(matches!(result.status, Status::Unknown));
        assert_eq!(result.evidence["error"], "operation timed out");
        server.await.unwrap();
    }
}
