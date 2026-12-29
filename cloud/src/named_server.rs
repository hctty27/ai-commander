//! Named HTTPS combined-server candidate. The default and fixture listen
//! only on literal loopback. Production may explicitly select a fixed
//! private IPv4 proxy listener with TLS; it cannot use test credentials or
//! mock OIDC.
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
    private_proxy: bool,
    pub(crate) dcr: bool,
    pub(crate) https_redirects: Vec<String>,
    pub(crate) cimd: Option<crate::cimd::CimdPolicy>,
    db: PathBuf,
    auth_db: PathBuf,
    binding: [u8; 32],
    tenant_mode: bool,
    postgres: Option<crate::storage::PostgresConfig>,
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

// The network address is supplied by the local operator, never by MCP
// arguments. Ipv4Addr::is_private is exactly the RFC1918 address ranges.
pub(crate) fn private_proxy_listener(addr: SocketAddr) -> bool {
    addr.port() != 0 && matches!(addr.ip(), std::net::IpAddr::V4(ip) if ip.is_private())
}

fn validate_listener(
    fixture: bool,
    addr: SocketAddr,
    loopback_proxy: bool,
    private_proxy: bool,
) -> Result<()> {
    ensure!(
        !(loopback_proxy && private_proxy),
        "named loopback and private proxy settings are mutually exclusive"
    );
    if private_proxy {
        ensure!(!fixture, "named private proxy is production-candidate only");
        ensure!(
            private_proxy_listener(addr),
            "named private proxy requires a fixed RFC1918 IPv4 listener"
        );
    } else {
        ensure!(
            addr.ip().is_loopback() && addr.port() != 0,
            "named HTTPS candidate requires a fixed literal loopback listener"
        );
    }
    Ok(())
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
        let loopback_proxy = match std::env::var("AIC_NAMED_LOOPBACK_PROXY") {
            Ok(v) => {
                ensure!(v == "1", "invalid named loopback proxy setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        let private_proxy = match std::env::var("AIC_NAMED_PRIVATE_PROXY") {
            Ok(v) => {
                ensure!(v == "1", "invalid named private proxy setting");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        validate_listener(fixture, addr, loopback_proxy, private_proxy)?;
        ensure!(
            crate::tls::configured()?,
            "named HTTPS server requires TLS certificate and private key"
        );
        let proxy = loopback_proxy || private_proxy;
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
        let tenant_mode = match std::env::var("AIC_TENANT_MODE") {
            Ok(v) => {
                ensure!(v == "1", "invalid tenant mode");
                true
            }
            Err(std::env::VarError::NotPresent) => false,
            Err(e) => return Err(e.into()),
        };
        let postgres = match std::env::var("AIC_DATABASE_BACKEND").as_deref() {
            Ok("sqlite") | Err(std::env::VarError::NotPresent) => {
                absent(&[
                    "AIC_POSTGRES_URL",
                    "AIC_POSTGRES_TLS",
                    "AIC_POSTGRES_CA_FILE",
                ])?;
                None
            }
            Ok("postgres") => {
                ensure!(tenant_mode, "PostgreSQL requires tenant mode");
                Some(crate::storage::PostgresConfig::from_env()?)
            }
            _ => anyhow::bail!("AIC_DATABASE_BACKEND must be sqlite or postgres"),
        };
        let (db, auth_db) = if postgres.is_none() {
            let db = private_path(db)?;
            let auth_db = private_path(&required("AIC_AUTH_DB")?)?;
            ensure!(db != auth_db, "relay and OAuth databases must be separate");
            (db, auth_db)
        } else {
            // PostgreSQL does not open or create SQLite files.
            (PathBuf::new(), PathBuf::new())
        };
        if !tenant_mode {
            absent(&["AIC_ACCOUNT_REGISTRATION", "AIC_ACCOUNT_TEST_MAIL_DIR"])?;
        }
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
            private_proxy,
            dcr,
            https_redirects,
            cimd,
            db,
            auth_db,
            binding,
            tenant_mode,
            postgres,
        })
    }

    pub async fn run(self) -> Result<()> {
        // Tenant startup acquires both private DB locks and proves the
        // matching migration markers before opening any HTTP listener. The
        // explicitly un-migrated legacy named mode remains separate.
        let (issuer, oauth, relay) = if self.tenant_mode {
            use crate::tenant_migration::LegacyConfig;
            // Validate optional mail configuration before migration; no
            // provider request is made during construction.
            let account_http = crate::account_http::AccountHttp::from_named(&self)?;
            let provider = required("AIC_OIDC_ISSUER")?;
            let oidc_subject = required("AIC_OIDC_OWNER_SUBJECT")?;
            let oauth_subject = required("AIC_AUTH_OWNER_SUBJECT")?;
            let oidc_client = required("AIC_OIDC_CLIENT_ID")?;
            let oidc_secret = required("AIC_OIDC_CLIENT_SECRET")?;
            let static_client = required("AIC_AUTH_CLIENT_ID")?;
            let static_redirect = required("AIC_AUTH_REDIRECT")?;
            let resource = required("AIC_AUTH_RESOURCE")?;
            // Reconstruct exactly the previous released binding, not a new
            // inferred user identity. Migration SQL verifies it before any
            // ownership assignment and preserves old session/token bytes.
            let auth_identity = crate::wire::digest(&serde_json::to_string(&[
                self.origin.as_str(),
                resource.as_str(),
                static_client.as_str(),
                static_redirect.as_str(),
                oauth_subject.as_str(),
                provider.as_str(),
                oidc_client.as_str(),
                oidc_subject.as_str(),
                if self.fixture {
                    "named-fixture"
                } else {
                    "named-production-candidate"
                },
            ])?);
            let session_binding = crate::wire::digest(&serde_json::to_string(&[
                self.origin.as_str(),
                provider.as_str(),
                oidc_client.as_str(),
                oidc_subject.as_str(),
                oidc_secret.as_str(),
                if self.fixture { "mock" } else { "google" },
            ])?);
            let legacy = LegacyConfig {
                auth_identity: &auth_identity,
                relay_identity: &self.binding,
                session_binding: &session_binding,
                oidc_issuer: &provider,
                oidc_subject: &oidc_subject,
                oauth_subject: &oauth_subject,
                static_client: &static_client,
                static_redirect: &static_redirect,
            };
            let (mut auth, prepared) = crate::oauth_db::AuthDb::open_tenant_prepare_backend(
                &self.auth_db,
                &legacy,
                chrono::Utc::now().timestamp(),
                self.postgres.as_ref(),
            )?;
            let (mut relay_db, marker) = crate::db::Db::open_tenant_prepare_backend(
                &self.db,
                &prepared,
                &legacy,
                self.postgres.as_ref(),
            )?;
            let ready = auth.finish_tenant(&relay_db, &prepared, &marker, &legacy)?;
            relay_db.set_tenant_ready(&ready)?;
            let issuer =
                crate::oauth_issuer::AuthorizationServer::from_named_tenant_db(&self, auth)?
                    .configure_oidc()
                    .await?
                    .configure_accounts(account_http)?;
            let oauth = crate::oauth_resource::OAuthResource::from_named_env(&self)?
                .context("named HTTPS requires configured protected resource")?
                .with_tenant_db(issuer.auth_db().context("tenant issuer DB unavailable")?)?;
            let relay = crate::relay::Relay::persistent_tenant(relay_db)?;
            (issuer, oauth, relay)
        } else {
            let issuer = crate::oauth_issuer::AuthorizationServer::from_named_env(&self)?
                .configure_oidc()
                .await?;
            let oauth = crate::oauth_resource::OAuthResource::from_named_env(&self)?
                .context("named HTTPS requires configured protected resource")?;
            let relay = crate::relay::Relay::persistent_named(&self.db, &self.binding)?;
            (issuer, oauth, relay)
        };
        let router = issuer.combined_named_router(relay, oauth, self.fixture)?;
        if self.private_proxy {
            crate::tls::serve_named_private_proxy(
                router,
                self.addr,
                "AI Commander named HTTPS private-proxy candidate on",
            )
            .await
        } else {
            crate::tls::serve(
                router,
                self.addr,
                "AI Commander named HTTPS loopback candidate on",
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn named_private_listener_is_exactly_fixed_rfc1918_ipv4() {
        for value in [
            "10.0.0.1:8765",
            "10.255.255.254:8765",
            "172.16.0.1:8765",
            "172.31.255.254:8765",
            "192.168.0.1:8765",
            "192.168.255.254:8765",
        ] {
            assert!(private_proxy_listener(addr(value)), "{value}");
            assert!(validate_listener(false, addr(value), false, true).is_ok());
            assert!(validate_listener(false, addr(value), false, false).is_err());
            assert!(validate_listener(false, addr(value), true, false).is_err());
            assert!(validate_listener(true, addr(value), false, true).is_err());
            assert!(validate_listener(false, addr(value), true, true).is_err());
        }
        for value in [
            "0.0.0.0:8765",
            "127.0.0.1:8765",
            "169.254.1.2:8765",
            "100.64.0.1:8765",
            "172.15.0.1:8765",
            "172.32.0.1:8765",
            "192.167.0.1:8765",
            "192.169.0.1:8765",
            "192.0.2.1:8765",
            "8.8.8.8:8765",
            "224.0.0.1:8765",
            "255.255.255.255:8765",
            "[::]:8765",
            "[::1]:8765",
            "[fd00::1]:8765",
            "[::ffff:10.0.0.1]:8765",
            "10.0.0.1:0",
        ] {
            assert!(!private_proxy_listener(addr(value)), "{value}");
            assert!(validate_listener(false, addr(value), false, true).is_err());
        }
    }

    #[test]
    fn default_and_fixture_keep_fixed_loopback_behavior() {
        for fixture in [false, true] {
            for value in ["127.0.0.1:8765", "[::1]:8765"] {
                assert!(validate_listener(fixture, addr(value), false, false).is_ok());
                assert!(validate_listener(fixture, addr(value), true, false).is_ok());
                assert!(validate_listener(fixture, addr(value), false, true).is_err());
            }
            for value in ["127.0.0.1:0", "[::1]:0", "0.0.0.0:8765"] {
                assert!(validate_listener(fixture, addr(value), false, false).is_err());
                assert!(validate_listener(fixture, addr(value), true, false).is_err());
            }
        }
    }
}
