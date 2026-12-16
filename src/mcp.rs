use std::time::Duration;

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, tool, tool_router,
    transport::stdio,
    ServiceExt,
};
use serde::Deserialize;

use crate::{report::Report, ssh, tls, Endpoint};

const TIMEOUT: Duration = Duration::from_secs(5);
const DELAY: Duration = Duration::from_millis(250);

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ScanParams {
    /// An explicitly authorized endpoint, formatted as host:port or [IPv6]:port.
    target: String,
}

#[derive(Clone)]
struct Scanner;

#[tool_router(server_handler)]
impl Scanner {
    #[tool(
        description = "Scan one explicitly authorized TLS endpoint for cryptographic properties. Makes two connections."
    )]
    async fn scan_tls(&self, Parameters(args): Parameters<ScanParams>) -> CallToolResult {
        let endpoint = match args.target.parse::<Endpoint>() {
            Ok(endpoint) => endpoint,
            Err(error) => return tool_error(format!("invalid TLS target: {error}")),
        };
        let trust = match tokio::task::spawn_blocking(|| tls::load_trust(None)).await {
            Ok(Ok(trust)) => trust,
            Ok(Err(error)) => return tool_error(format!("load TLS trust: {error:#}")),
            Err(error) => return tool_error(format!("TLS trust task failed: {error}")),
        };
        let first = tls::scan(&endpoint, TIMEOUT, false, &trust).await;
        tokio::time::sleep(DELAY).await;
        let second = tls::scan(&endpoint, TIMEOUT, true, &trust).await;
        report_result(Report::new(vec![first, second]))
    }

    #[tool(
        description = "Scan one explicitly authorized SSH endpoint for advertised cryptographic algorithms."
    )]
    async fn scan_ssh(&self, Parameters(args): Parameters<ScanParams>) -> CallToolResult {
        let endpoint = match args.target.parse::<Endpoint>() {
            Ok(endpoint) => endpoint,
            Err(error) => return tool_error(format!("invalid SSH target: {error}")),
        };
        report_result(Report::new(vec![ssh::scan(&endpoint, TIMEOUT).await]))
    }
}

fn tool_error(message: String) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(message)])
}

fn report_result(report: Report) -> CallToolResult {
    match serde_json::to_string(&report) {
        Ok(json) => CallToolResult::success(vec![ContentBlock::text(json)]),
        Err(error) => tool_error(format!("serialize scan report: {error}")),
    }
}

pub(crate) async fn serve() -> anyhow::Result<()> {
    Scanner.serve(stdio()).await?.waiting().await?;
    Ok(())
}
