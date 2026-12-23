//! Named HTTPS combined-server candidate. It deliberately still listens only
//! on literal loopback. A fixture may use localhost and a loopback mock OIDC;
//! the production candidate can never use either test credentials or mock OIDC.
use anyhow::{Context, Result, ensure};
use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};
use url::{Host, Url};

pub struct NamedServer {
    pub(crate) origin: String,
    pub(crate) host: String,
    pub(crate) addr: SocketAddr,
    pub(crate) fixture: bool,
    pub(crate) dcr: bool,
    pub(crate) https_redirects: Vec<String>,
    pub(crate) cimd: Option<crate::cimd::CimdPolicy>,
    db: PathBuf,
    binding: [u8; 32],
}

fn required(key: &str) -> Result<String> {
    let v = std::env::var(key).with_context(|| format!("missing {key}"))?;
    ensure!(!v.is_empty() && v.len() <= 4096, "invalid {key}");
    Ok(v)
}
fn absent(keys: &[&str]) -> Result<()> {
    for key in keys {
        ensure!(
            std::env::var_os(key).is_none(),
            "{key} not allowed for named HTTPS server"
        );
    }
    Ok(())
}
fn private_path(raw: &str) -> Result<PathBuf> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let p = Path::new(raw);
    ensure!(
        p.is_absolute() && p.file_name().is_some(),
        "named HTTPS database requires an absolute file path"
    );
    let parent = p.parent().context("missing database parent")?;
    let m = std::fs::symlink_metadata(parent)?;
    ensure!(
        parent.canonicalize()? == parent
            && m.is_dir()
            && m.uid() == unsafe { libc::geteuid() }
            && m.permissions().mode() & 0o077 == 0,
        "named HTTPS databases require a canonical private directory"
    );
    if let Ok(m) = std::fs::symlink_metadata(p) {
        ensure!(
            m.is_file()
                && m.uid() == unsafe { libc::geteuid() }
                && m.permissions().mode() & 0o077 == 0
                && m.nlink() == 1,
            "named HTTPS database must be a private regular file"
        );
    }
    Ok(p.to_owned())
}

impl NamedServer {
    pub fn from_env(mode: &str, addr: SocketAddr, db: &str) -> Result<Self> {
        let fixture = match mode {
            "fixture" => true,
            "production-candidate" => false,
            _ => anyhow::bail!("invalid AIC_NAMED_HTTPS_MODE"),
        };
        ensure!(
            unsafe { libc::geteuid() } != 0,
            "named HTTPS server requires a dedicated non-root account"
        );
        // No fall-through to the older test-owner-token server.
        absent(&[
            "AIC_TEST_OWNER_TOKEN",
            "AIC_AUTH_TEST_OWNER_TOKEN",
            "AIC_COMBINED_LOCAL_PREVIEW",
            "AIC_AUTH_SERVER_LOCAL_PREVIEW",
            "AIC_OAUTH_MOCK_LOOPBACK",
            "AIC_AUTH_CIMD_MOCK_URLS",
            "AIC_AUTH_CIMD_URLS",
            "AIC_AUTH_DCR_LOCAL_PREVIEW",
            "AIC_AUTH_DCR_HTTPS_REDIRECTS",
        ])?;
        ensure!(
            addr.ip().is_loopback() && addr.port() != 0,
            "named HTTPS candidate requires a fixed literal loopback listener"
        );
        ensure!(
            crate::tls::configured()?,
            "named HTTPS server requires TLS certificate and private key"
        );
        let proxy = match std::env::var("AIC_NAMED_LOOPBACK_PROXY") {
            Ok(v) => {
                ensure!(v == "1", "invalid named loopback proxy setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        let origin = required("AIC_AUTH_ISSUER")?;
        let u = Url::parse(&origin)?;
        let Some(Host::Domain(host)) = u.host() else {
            anyhow::bail!("named HTTPS server requires a DNS hostname");
        };
        ensure!(
            u.scheme() == "https"
                && u.path() == "/"
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && u.as_str().strip_suffix('/') == Some(origin.as_str())
                && host.len() <= 253
                && host.split('.').all(|l| !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
                && (proxy || u.port_or_known_default() == Some(addr.port())),
            "named HTTPS requires exact canonical origin and matching listener port"
        );
        let provider = required("AIC_OIDC_ISSUER")?;
        if fixture {
            ensure!(
                host == "localhost"
                    && std::env::var("AIC_OIDC_MOCK_LOOPBACK").as_deref() == Ok("1")
                    && crate::tls::explicit_ca(),
                "fixture requires localhost, explicit CA and isolated mock OIDC"
            );
        } else {
            absent(&["AIC_OIDC_MOCK_LOOPBACK", "AIC_TLS_CA"])?;
            ensure!(
                host.contains('.')
                    && !host.ends_with(".localhost")
                    && !host.ends_with(".local")
                    && provider == "https://accounts.google.com",
                "production candidate requires named HTTPS and Google OIDC"
            );
        }
        let dcr = match std::env::var("AIC_NAMED_DCR") {
            Ok(v) => {
                ensure!(v == "1", "invalid named DCR setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        let https_redirects = match std::env::var("AIC_NAMED_DCR_HTTPS_REDIRECTS") {
            Ok(v) => {
                ensure!(dcr, "named HTTPS callbacks require explicit named DCR");
                serde_json::from_str::<Vec<String>>(&v)?
            }
            Err(std::env::VarError::NotPresent) => vec![],
            Err(e) => return Err(e.into()),
        };
        ensure!(https_redirects.len() <= 32 && https_redirects.iter().all(|r| {
            Url::parse(r).is_ok_and(|u| u.scheme()=="https" && matches!(u.host(),Some(Host::Domain(h)) if h.contains('.') && !h.ends_with('.') && !h.ends_with(".localhost") && !h.ends_with(".local"))
                && u.username().is_empty() && u.password().is_none() && u.query().is_none() && u.fragment().is_none()
                && u.as_str()==r && u.path()!="/")
        }), "invalid named DCR HTTPS allowlist");
        let resource = format!("{origin}/mcp");
        let cimd = crate::cimd::CimdPolicy::from_named_env(&origin, &resource, fixture, addr.ip())?;
        ensure!(
            required("AIC_AUTH_RESOURCE")? == resource
                && required("AIC_OAUTH_RESOURCE")? == resource
                && required("AIC_OAUTH_ISSUER")? == origin
                && required("AIC_OAUTH_INTROSPECTION_URL")? == format!("{origin}/introspect"),
            "named HTTPS requires exact same-origin issuer, resource and introspection"
        );
        let owner = required("AIC_AUTH_OWNER_SUBJECT")?;
        let oidc_owner = required("AIC_OIDC_OWNER_SUBJECT")?;
        ensure!(
            required("AIC_OAUTH_OWNER_SUBJECT")? == owner && owner == oidc_owner,
            "named HTTPS requires exact same verified owner subject"
        );
        let id = required("AIC_AUTH_INTROSPECTION_ID")?;
        let secret = required("AIC_AUTH_INTROSPECTION_SECRET")?;
        ensure!(
            required("AIC_OAUTH_CLIENT_ID")? == id
                && required("AIC_OAUTH_CLIENT_SECRET")? == secret,
            "named HTTPS requires matching internal introspection credentials"
        );
        let oidc_client = required("AIC_OIDC_CLIENT_ID")?;
        let oidc_secret = required("AIC_OIDC_CLIENT_SECRET")?;
        ensure!(
            oidc_secret != secret,
            "OIDC and introspection secrets must differ"
        );
        let db = private_path(db)?;
        let auth_db = private_path(&required("AIC_AUTH_DB")?)?;
        ensure!(db != auth_db, "relay and OAuth databases must be separate");
        let binding = crate::wire::digest(&serde_json::to_string(&[
            mode,
            &origin,
            &provider,
            &owner,
            &oidc_client,
        ])?);
        let host = host.to_owned();
        Ok(Self {
            origin,
            host,
            addr,
            fixture,
            dcr,
            https_redirects,
            cimd,
            db,
            binding,
        })
    }

    pub async fn run(self) -> Result<()> {
        // Establish validated OIDC configuration before opening relay DB and
        // before any listener exists. No legacy test bearer in either role.
        let issuer = crate::oauth_issuer::AuthorizationServer::from_named_env(&self)?
            .configure_oidc()
            .await?;
        let oauth = crate::oauth_resource::OAuthResource::from_named_env(&self)?
            .context("named HTTPS requires configured protected resource")?;
        let relay = crate::relay::Relay::persistent_named(&self.db, &self.binding)?;
        let router = issuer.combined_named_router(relay, oauth, self.fixture)?;
        crate::tls::serve(
            router,
            self.addr,
            "AI Commander named HTTPS loopback candidate on",
        )
        .await
    }
}
