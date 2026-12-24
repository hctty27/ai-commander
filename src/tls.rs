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
    sync::Arc,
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
fn roots() -> Result<Option<Vec<rustls::pki_types::CertificateDer<'static>>>> {
    let Some(path) = std::env::var_os("AIC_TLS_CA") else {
        return Ok(None);
    };
    let bytes = read_bounded(Path::new(&path), false)?;
    let certs = rustls_pemfile::certs(&mut std::io::Cursor::new(bytes))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ensure!(
        !certs.is_empty() && certs.len() <= 32,
        "invalid explicit CA certificate bundle"
    );
    Ok(Some(certs))
}
pub fn explicit_ca() -> bool {
    std::env::var_os("AIC_TLS_CA").is_some()
}
pub fn http_builder(builder: reqwest::ClientBuilder) -> Result<reqwest::ClientBuilder> {
    let Some(certs) = roots()? else {
        return Ok(builder);
    };
    let mut builder = builder.tls_built_in_root_certs(false);
    for cert in certs {
        builder = builder.add_root_certificate(reqwest::Certificate::from_der(cert.as_ref())?);
    }
    Ok(builder)
}
pub fn websocket_connector() -> Result<Option<tokio_tungstenite::Connector>> {
    let Some(certs) = roots()? else {
        return Ok(None);
    };
    let mut store = rustls::RootCertStore::empty();
    for cert in certs {
        store.add(cert)?;
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(store)
    .with_no_client_auth();
    Ok(Some(tokio_tungstenite::Connector::Rustls(Arc::new(config))))
}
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
