use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

use tokio::process::Command;

use crate::report::{Finding, Priority, Status};

pub(crate) async fn collect(timeout: Duration) -> Vec<Finding> {
    let mut findings = vec![Finding {
        target: "local".into(),
        probe: "operating_system".into(),
        status: Status::Observed,
        priority: Priority::Informational,
        evidence: BTreeMap::from([
            ("os".into(), std::env::consts::OS.into()),
            ("architecture".into(), std::env::consts::ARCH.into()),
        ]),
        recommendation: "Use the operating system and application inventories to identify vendors and versions requiring PQC upgrades.".into(),
    }];
    findings.push(version("ssh", &["-V"], timeout).await);
    findings.push(version("openssl", &["version"], timeout).await);
    findings.push(sshd_config(timeout).await);
    findings
}

async fn run(program: &str, args: &[&str], timeout: Duration) -> Result<String, String> {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null()).kill_on_drop(true);
    let output = tokio::time::timeout(timeout, command.output())
        .await
        .map_err(|_| format!("{program} timed out"))?
        .map_err(|err| format!("cannot run {program}: {err}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() {
        return Err(format!(
            "{program} exited {}: {}",
            output.status,
            stderr.trim()
        ));
    }
    if stdout.trim().is_empty() {
        Ok(stderr.trim().to_owned())
    } else {
        Ok(stdout.trim().to_owned())
    }
}

async fn version(program: &str, args: &[&str], timeout: Duration) -> Finding {
    match run(program, args, timeout).await {
        Ok(output) if !output.is_empty() => Finding {
            target: "local".into(),
            probe: format!("{program}_version"),
            status: Status::Observed,
            priority: Priority::Informational,
            evidence: BTreeMap::from([("version".into(), output)]),
            recommendation:
                "Check vendor PQC support and the version actually used by each running service."
                    .into(),
        },
        Ok(_) => Finding::unknown(
            "local".into(),
            &format!("{program}_version"),
            "empty version output",
        ),
        Err(err) => Finding::unknown("local".into(), &format!("{program}_version"), err),
    }
}

async fn sshd_config(timeout: Duration) -> Finding {
    match run("sshd", &["-T"], timeout).await {
        Ok(output) => {
            let evidence: BTreeMap<String, String> = output
                .lines()
                .filter_map(|line| line.split_once(' '))
                .filter(|(key, _)| {
                    matches!(
                        *key,
                        "kexalgorithms" | "hostkeyalgorithms" | "ciphers" | "macs"
                    )
                })
                .map(|(key, value)| (key.to_owned(), value.to_owned()))
                .collect();
            if evidence.is_empty() {
                return Finding::unknown(
                    "local".into(),
                    "sshd_configuration",
                    "sshd returned no recognized crypto settings",
                );
            }
            Finding {
                target: "local".into(),
                probe: "sshd_configuration".into(),
                status: Status::Observed,
                priority: Priority::Review,
                evidence,
                recommendation: "Compare effective default SSH settings with remote observations; Match rules, service arguments, and other SSH servers may differ.".into(),
            }
        }
        Err(err) => Finding::unknown("local".into(), "sshd_configuration", err),
    }
}
