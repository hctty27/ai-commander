//! Device client TLS trust configuration, independent of relay-only TLS keys,
//! listeners, OAuth and SQLite. Explicit CA is local configuration only.
use anyhow::{Result, ensure};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    path::Path,
    sync::Arc,
};

// Keep Unix final-component no-follow semantics. On Windows open a final
// reparse point itself rather than following it, then reject it from handle
// metadata. Parent path resolution is unchanged, as with Unix O_NOFOLLOW.
#[cfg(unix)]
fn open_ca(path: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?)
}
#[cfg(windows)]
fn open_ca(path: &Path) -> Result<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    // Win32 FILE_FLAG_OPEN_REPARSE_POINT / FILE_ATTRIBUTE_REPARSE_POINT.
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    ensure!(
        file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
        "explicit TLS CA must not be a reparse point"
    );
    Ok(file)
}
fn read_ca(path: &Path) -> Result<Vec<u8>> {
    let mut file = open_ca(path)?;
    let info = file.metadata()?;
    ensure!(
        info.is_file() && info.len() <= 1024 * 1024,
        "TLS file must be a bounded regular file"
    );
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
    let bytes = read_ca(Path::new(&path))?;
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
