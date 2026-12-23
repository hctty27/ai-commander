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
    let oauth = ai_commander::oauth_resource::OAuthResource::from_env()?;
    let router = match std::env::var("AIC_COMBINED_LOCAL_PREVIEW") {
        Ok(v) => {
            ensure!(v == "1", "invalid combined preview setting");
            let issuer = ai_commander::oauth_issuer::AuthorizationServer::from_env()?
                .configure_oidc()
                .await?;
            issuer.check_bind(addr)?;
            issuer.combined_router(
                s,
                oauth.context("combined preview requires OAuth resource config")?,
            )?
        }
        Err(std::env::VarError::NotPresent) => s.with_oauth_resource(oauth).router(),
        Err(e) => return Err(e.into()),
    };
    let listen = tokio::net::TcpListener::bind(addr).await?;
    println!("AI Commander isolated preview on {}", listen.local_addr()?);
    axum::serve(listen, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
