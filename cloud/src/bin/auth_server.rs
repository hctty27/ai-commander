use ai_commander_cloud::oauth_issuer::AuthorizationServer;
use anyhow::Result;
#[tokio::main]
async fn main() -> Result<()> {
    let s = AuthorizationServer::from_env()?.configure_oidc().await?;
    let addr = std::env::args()
        .nth(1)
        .unwrap_or("127.0.0.1:8766".into())
        .parse::<std::net::SocketAddr>()?;
    s.check_bind(addr)?;
    ai_commander_cloud::tls::serve(
        s.router(),
        addr,
        "AI Commander local OAuth authorization preview on",
    )
    .await
}
