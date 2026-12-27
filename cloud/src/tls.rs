//! TLS transport for the isolated Rust preview. An explicit CA may be used
//! for synthetic certificates; neither HTTP nor WSS disables verification.
use anyhow::{Context, Result, ensure};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use std::{
    fs::OpenOptions,
    io::Read,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::Duration,
};

pub fn configured() -> Result<bool> {
    let cert = std::env::var_os("AIC_TLS_CERT");
    let key = std::env::var_os("AIC_TLS_KEY");
    ensure!(
        cert.is_some() == key.is_some(),
        "configure both TLS certificate and private key"
    );
    Ok(cert.is_some())
}
fn read_bounded(path: &Path, private: bool) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let info = file.metadata()?;
    ensure!(
        info.is_file() && info.len() <= 1024 * 1024,
        "TLS file must be a bounded regular file"
    );
    if private {
        ensure!(
            info.uid() == unsafe { libc::geteuid() }
                && info.permissions().mode() & 0o077 == 0
                && info.nlink() == 1,
            "TLS private key must be a private owner-controlled regular file"
        );
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(1024 * 1024 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        !bytes.is_empty() && bytes.len() <= 1024 * 1024,
        "invalid TLS file size"
    );
    Ok(bytes)
}
pub use crate::tls_client::{explicit_ca, http_builder, websocket_connector};
pub async fn serve(router: Router, addr: SocketAddr, headline: &str) -> Result<()> {
    ensure!(
        addr.ip().is_loopback(),
        "TLS preview still requires loopback listener"
    );
    serve_inner(router, addr, headline, false).await
}

// Only the validated named production candidate calls this internal path.
// All existing public preview/fixture callers retain the loopback-only gate.
pub(crate) async fn serve_named_private_proxy(
    router: Router,
    addr: SocketAddr,
    headline: &str,
) -> Result<()> {
    ensure!(
        crate::named_server::private_proxy_listener(addr),
        "named private proxy requires a fixed RFC1918 IPv4 listener"
    );
    serve_inner(router, addr, headline, true).await
}

async fn serve_inner(
    router: Router,
    addr: SocketAddr,
    headline: &str,
    require_tls: bool,
) -> Result<()> {
    let configured = configured()?;
    ensure!(
        !require_tls || configured,
        "named private proxy requires TLS certificate and private key"
    );
    if configured {
        let cert = read_bounded(
            Path::new(&std::env::var_os("AIC_TLS_CERT").context("missing TLS certificate")?),
            false,
        )?;
        let key = read_bounded(
            Path::new(&std::env::var_os("AIC_TLS_KEY").context("missing TLS private key")?),
            true,
        )?;
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = RustlsConfig::from_pem(cert, key)
            .await
            .context("invalid TLS certificate or private key")?;
        let listener = std::net::TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        println!("{headline} {} (HTTPS/WSS)", listener.local_addr()?);
        let handle = axum_server::Handle::new();
        let shutdown = handle.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            shutdown.graceful_shutdown(Some(Duration::from_secs(10)));
        });
        axum_server::from_tcp_rustls(listener, config)
            .handle(handle)
            .serve(router.into_make_service())
            .await?;
    } else {
        ensure!(
            !explicit_ca(),
            "explicit TLS CA requires TLS server certificate/key"
        );
        let listener = tokio::net::TcpListener::bind(addr).await?;
        println!("{headline} {}", listener.local_addr()?);
        axum::serve(listener, router)
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;
    }
    Ok(())
}
