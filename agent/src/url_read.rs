//! Device-side public HTTP(S) URL reads. Every redirect is independently
//! validated; DNS results are checked then pinned, no proxy or credentials.
use crate::{
    documents,
    wire::{fail, ok},
};
use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, Url, header};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::Duration};
const MAX_BODY: usize = 1024 * 1024;
const MAX_TEXT: usize = 700_000;
const MAX_REDIRECTS: usize = 3;

fn parse(raw: &str) -> Result<Url> {
    ensure!(
        !raw.is_empty()
            && raw.len() <= 4096
            && !raw
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\'),
        "invalid URL"
    );
    let url = Url::parse(raw).context("invalid URL")?;
    ensure!(
        matches!(url.scheme(), "http" | "https"),
        "only HTTP(S) URLs are supported"
    );
    ensure!(
        url.host_str().is_some() && url.username().is_empty() && url.password().is_none(),
        "URL credentials are not allowed"
    );
    // Even explicit empty userinfo is rejected; URL parsing may strip it.
    let authority = raw
        .split_once("://")
        .map(|(_, s)| s.split(['/', '?', '#']).next().unwrap_or(""))
        .unwrap_or("");
    ensure!(!authority.contains('@'), "URL credentials are not allowed");
    ensure!(url.fragment().is_none(), "URL fragments are not supported");
    Ok(url)
}
fn public_domain(url: &Url) -> Result<&str> {
    ensure!(
        matches!(url.port_or_known_default(), Some(80) | Some(443))
            && (url.scheme() == "http" && url.port_or_known_default() == Some(80)
                || url.scheme() == "https" && url.port_or_known_default() == Some(443)),
        "nonstandard HTTP(S) ports are not allowed"
    );
    let Some(url::Host::Domain(host)) = url.host() else {
        bail!("IP-literal URL targets are not allowed")
    };
    ensure!(
        host.contains('.')
            && !host.ends_with('.')
            && !host.eq_ignore_ascii_case("localhost")
            && ![
                ".localhost",
                ".local",
                ".internal",
                ".home.arpa",
                ".onion",
                ".test",
                ".invalid",
                ".example"
            ]
            .iter()
            .any(|suffix| host.ends_with(suffix)),
        "nonpublic DNS hostname refused"
    );
    Ok(host)
}
fn validate_addresses(addresses: &[SocketAddr]) -> Result<()> {
    ensure!(
        !addresses.is_empty() && addresses.len() <= 32,
        "URL DNS resolution failed or too many records"
    );
    ensure!(
        addresses.iter().all(|a| crate::public_net::public(a.ip())),
        "URL DNS resolved to a nonpublic address"
    );
    Ok(())
}

#[cfg(feature = "url-fixture")]
fn fixture_origin() -> Option<Url> {
    let raw = std::env::var("AIC_URL_FIXTURE_ORIGIN").ok()?;
    let url = parse(&raw).ok()?;
    if url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1")
        && url.port().is_some()
        && url.path() == "/"
        && url.query().is_none()
    {
        Some(url)
    } else {
        None
    }
}
#[cfg(not(feature = "url-fixture"))]
fn fixture_origin() -> Option<Url> {
    None
}
async fn fetch_url(mut url: Url) -> Result<(String, Vec<u8>)> {
    let fixture = fixture_origin().filter(|base| base.origin() == url.origin());
    for hop in 0..=MAX_REDIRECTS {
        let fixture_mode = fixture.is_some();
        let mut builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(4))
            .pool_max_idle_per_host(0);
        let addresses = if fixture_mode {
            ensure!(
                fixture
                    .as_ref()
                    .is_some_and(|base| base.origin() == url.origin()),
                "fixture redirect outside its exact origin"
            );
            vec![SocketAddr::from((
                [127, 0, 0, 1],
                url.port().context("fixture port required")?,
            ))]
        } else {
            let host = public_domain(&url)?;
            let port = url.port_or_known_default().context("URL port missing")?;
            let addresses: Vec<_> = tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::lookup_host((host, port)),
            )
            .await
            .map_err(|_| anyhow::anyhow!("URL DNS lookup timed out"))?
            .map_err(|_| anyhow::anyhow!("URL DNS lookup failed"))?
            .collect();
            validate_addresses(&addresses)?;
            builder = builder.resolve_to_addrs(host, &addresses);
            addresses
        };
        let client = builder
            .build()
            .map_err(|_| anyhow::anyhow!("URL HTTP client initialization failed"))?;
        let mut response = client
            .get(url.clone())
            .header(header::ACCEPT_ENCODING, "identity")
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("URL connection, TLS or request failed"))?;
        ensure!(
            response
                .remote_addr()
                .is_some_and(|a| addresses.contains(&a)),
            "URL connected address did not match validated addresses"
        );
        let status = response.status();
        if status.is_redirection() {
            ensure!(hop < MAX_REDIRECTS, "URL redirect limit exceeded");
            ensure!(
                matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308),
                "unsupported URL redirect"
            );
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|h| h.to_str().ok())
                .context("URL redirect has no valid Location")?;
            ensure!(
                !location.is_empty()
                    && !location
                        .bytes()
                        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b'\\'),
                "invalid redirect URL"
            );
            // Check the raw absolute/scheme-relative Location's credentials before normalization.
            if location.contains("://") {
                parse(location)?;
            } else if location.starts_with("//") {
                parse(&format!("{}:{location}", url.scheme()))?;
            }
            let next = url.join(location).context("invalid redirect target")?;
            let next = parse(next.as_str())?;
            ensure!(
                url.scheme() != "https" || next.scheme() == "https",
                "HTTPS downgrade refused"
            );
            url = next;
            continue;
        }
        ensure!(
            status.is_success(),
            "HTTP error! Status: {}",
            status.as_u16()
        );
        ensure!(
            response
                .headers()
                .get(header::CONTENT_ENCODING)
                .is_none_or(|h| h.to_str().is_ok_and(|v| v.eq_ignore_ascii_case("identity"))),
            "compressed URL response refused"
        );
        ensure!(
            response
                .content_length()
                .is_none_or(|n| n <= MAX_BODY as u64),
            "URL response exceeds size limit"
        );
        let mime = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|h| h.to_str().ok())
            .unwrap_or("text/plain")
            .split(';')
            .next()
            .unwrap_or("text/plain")
            .trim()
            .to_ascii_lowercase();
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow::anyhow!("URL body read failed"))?
        {
            ensure!(
                body.len().saturating_add(chunk.len()) <= MAX_BODY,
                "URL response exceeds size limit"
            );
            body.extend_from_slice(&chunk);
        }
        // Do not make a second URL request to parse PDFs.
        let mime = if mime == "application/pdf" || url.path().to_ascii_lowercase().ends_with(".pdf")
        {
            "application/pdf".into()
        } else {
            mime
        };
        return Ok((mime, body));
    }
    bail!("URL redirect limit exceeded")
}
fn format_response(mime: &str, body: &[u8], url: &Url) -> Result<Value> {
    match mime {
        "application/pdf" => {
            ensure!(body.starts_with(b"%PDF-"), "PDF signature mismatch");
            documents::read_special("pdf", body, &json!({"path":url.path()}))
        }
        "image/png" => image_response("png", mime, body, url),
        "image/jpeg" => image_response("jpeg", mime, body, url),
        "image/gif" => image_response("gif", mime, body, url),
        "image/webp" => image_response("webp", mime, body, url),
        // Upstream treats SVG as text unless a widget specifically requests it.
        m if m.starts_with("text/")
            || matches!(
                m,
                "application/json"
                    | "application/xml"
                    | "application/javascript"
                    | "application/xhtml+xml"
                    | "image/svg+xml"
            )
            || m.ends_with("+json")
            || m.ends_with("+xml") =>
        {
            let text = String::from_utf8_lossy(body);
            ensure!(text.len() <= MAX_TEXT, "URL text exceeds response limit");
            Ok(ok(text.into_owned()))
        }
        _ => bail!("unsupported URL content type"),
    }
}
fn image_response(ext: &str, mime: &str, body: &[u8], url: &Url) -> Result<Value> {
    let mut r = documents::read_special(ext, body, &json!({}))?;
    let mut safe = url.clone();
    safe.set_query(None);
    r["content"]
        .as_array_mut()
        .context("image response")?
        .insert(
            0,
            json!({"type":"text","text":format!("Image file: {safe} ({mime})\n")}),
        );
    Ok(r)
}

pub async fn read(args: &Value) -> Value {
    let result = async {
        let raw = args["path"].as_str().context("missing URL path")?;
        let url = parse(raw)?;
        // Overall deadline includes DNS, all redirects and reading the body.
        let (mime, bytes) = tokio::time::timeout(Duration::from_secs(6), fetch_url(url.clone()))
            .await
            .map_err(|_| anyhow::anyhow!("URL fetch timed out"))??;
        format_response(&mime, &bytes, &url)
    }
    .await;
    result.unwrap_or_else(|e| fail(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_policy_rejects_special_targets() {
        for raw in [
            "file:///etc/passwd",
            "http://user@public.example.com/",
            "http://@public.example.com/",
            "http://public.example.com:8080/",
            "http://127.0.0.1/",
            "http://[::1]/",
            "http://169.254.169.254/",
            "http://2130706433/",
            "http://localhost/",
            "http://thing.local/",
            "http://public.example.com/#frag",
            "http://public.example.com/\\bad",
        ] {
            assert!(
                parse(raw)
                    .and_then(|u| public_domain(&u).map(|_| ()))
                    .is_err(),
                "{raw}"
            );
        }
        assert!(
            parse("https://example.com/a?q=1")
                .and_then(|u| public_domain(&u).map(|_| ()))
                .is_ok()
        );
    }
    #[test]
    fn mixed_dns_answers_fail_closed() {
        assert!(validate_addresses(&["1.1.1.1:443".parse().unwrap()]).is_ok());
        assert!(
            validate_addresses(&[
                "1.1.1.1:443".parse().unwrap(),
                "10.0.0.1:443".parse().unwrap()
            ])
            .is_err()
        );
        assert!(validate_addresses(&["[::ffff:127.0.0.1]:443".parse().unwrap()]).is_err());
        assert!(validate_addresses(&[]).is_err());
    }
}
