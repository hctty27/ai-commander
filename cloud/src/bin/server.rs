use ai_commander_cloud::relay::Relay;
use anyhow::{Context, Result, ensure};
#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("version") {
        ensure!(std::env::args_os().count() == 2, "usage: server version");
        println!(
            "AI Commander Cloud {}",
            option_env!("AIC_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
        );
        return Ok(());
    }
    if std::env::args().nth(1).as_deref() == Some("migrate-sqlite-to-postgres") {
        let args: Vec<_> = std::env::args_os().collect();
        ensure!(
            args.len() == 4,
            "usage: server migrate-sqlite-to-postgres /absolute/relay.sqlite /absolute/oauth.sqlite"
        );
        let relay = std::path::PathBuf::from(&args[2]);
        let auth = std::path::PathBuf::from(&args[3]);
        return tokio::task::spawn_blocking(move || {
            ai_commander_cloud::migrate_sqlite_to_postgres(&relay, &auth)
        })
        .await?;
    }
    let addr = std::env::args()
        .nth(1)
        .unwrap_or("127.0.0.1:8765".into())
        .parse::<std::net::SocketAddr>()?;
    match std::env::var("AIC_NAMED_HTTPS_MODE") {
        Ok(mode) => {
            let db = std::env::args()
                .nth(2)
                .context("named HTTPS requires persistent relay database")?;
            ensure!(
                std::env::args().len() == 3,
                "unexpected named server arguments"
            );
            return ai_commander_cloud::named_server::NamedServer::from_env(&mode, addr, &db)?
                .run()
                .await;
        }
        Err(std::env::VarError::NotPresent) => {}
        Err(e) => return Err(e.into()),
    }
    let token = std::env::var("AIC_TEST_OWNER_TOKEN")
        .context("AIC_TEST_OWNER_TOKEN must be a high-entropy test-only secret")?;
    ensure!(
        addr.ip().is_loopback(),
        "pre-production build is loopback-only"
    );
    let s = if let Some(path) = std::env::args().nth(2) {
        Relay::persistent(&token, std::path::Path::new(&path))?
    } else {
        Relay::new(&token)?
    };
    let oauth = ai_commander_cloud::oauth_resource::OAuthResource::from_env()?;
    let router = match std::env::var("AIC_COMBINED_LOCAL_PREVIEW") {
        Ok(v) => {
            ensure!(v == "1", "invalid combined preview setting");
            let issuer = ai_commander_cloud::oauth_issuer::AuthorizationServer::from_env()?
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
    ai_commander_cloud::tls::serve(router, addr, "AI Commander isolated preview on").await
}
