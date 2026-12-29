//! Test-only loopback client fixture. Not an agent and cannot run tools.
use ai_commander::tls_client;
use anyhow::{Result, ensure};
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mode = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing fixture mode"))?;
    let raw = args
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing fixture URL"))?;
    ensure!(args.next().is_none(), "invalid fixture args");
    let url = reqwest::Url::parse(&raw)?;
    ensure!(
        matches!(url.host_str(), Some("127.0.0.1" | "localhost")) && url.port().is_some(),
        "test fixture requires literal loopback or localhost with explicit port"
    );
    match mode.as_str() {
        "https" => {
            ensure!(url.scheme() == "https", "test HTTPS only");
            let http = tls_client::http_builder(
                reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(Duration::from_secs(5)),
            )?
            .build()?;
            let body = http
                .get(url)
                .send()
                .await?
                .error_for_status()?
                .text()
                .await?;
            ensure!(
                body == "synthetic client TLS proof",
                "unexpected fixture body"
            );
        }
        "wss" => {
            ensure!(url.scheme() == "wss", "test WSS only");
            let connector = tls_client::websocket_connector()?;
            let (_stream, response) = tokio::time::timeout(
                Duration::from_secs(5),
                tokio_tungstenite::connect_async_tls_with_config(raw, None, false, connector),
            )
            .await??;
            ensure!(response.status().as_u16() == 101, "unexpected WSS status");
        }
        _ => anyhow::bail!("unknown fixture mode"),
    }
    println!("synthetic client TLS proof");
    Ok(())
}
