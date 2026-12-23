use ai_commander::relay::Relay;
use anyhow::{Context, Result, ensure};
#[tokio::main]
async fn main() -> Result<()> {
    let token = std::env::var("AIC_TEST_OWNER_TOKEN")
        .context("AIC_TEST_OWNER_TOKEN must be a high-entropy test-only secret")?;
    let addr = std::env::args()
        .nth(1)
        .unwrap_or("127.0.0.1:8765".into())
        .parse::<std::net::SocketAddr>()?;
    ensure!(
        addr.ip().is_loopback(),
        "pre-production build is loopback-only"
    );
    let s = if let Some(path) = std::env::args().nth(2) {
        Relay::persistent(&token, std::path::Path::new(&path))?
    } else {
        Relay::new(&token)?
    };
    let s = s.with_oauth_resource(ai_commander::oauth_resource::OAuthResource::from_env()?);
    let listen = tokio::net::TcpListener::bind(addr).await?;
    println!("AI Commander isolated preview on {}", listen.local_addr()?);
    axum::serve(listen, s.router())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
