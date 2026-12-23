use ai_commander::oauth_issuer::AuthorizationServer;
use anyhow::Result;
#[tokio::main]
async fn main() -> Result<()> {
    let s = AuthorizationServer::from_env()?.configure_oidc().await?;
    let addr = std::env::args()
        .nth(1)
        .unwrap_or("127.0.0.1:8766".into())
        .parse::<std::net::SocketAddr>()?;
    s.check_bind(addr)?;
    let listen = tokio::net::TcpListener::bind(addr).await?;
    println!(
        "AI Commander local OAuth authorization preview on {}",
        listen.local_addr()?
    );
    axum::serve(listen, s.router())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
