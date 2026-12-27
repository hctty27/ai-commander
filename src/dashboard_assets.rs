//! Immutable, precompressed dashboard JS/CSS representations only.
//! Authentication, HTML, installer and API routes retain their existing handlers.
use axum::{
    body::Body,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};

include!("../web/dashboard_etags.rs");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Encoding {
    Identity,
    Gzip,
    Br,
}
impl Encoding {
    fn name(self) -> Option<&'static str> {
        match self {
            Self::Identity => None,
            Self::Gzip => Some("gzip"),
            Self::Br => Some("br"),
        }
    }
}
#[derive(Clone, Copy)]
struct Variant {
    bytes: &'static [u8],
    etag: &'static str,
}
pub(super) struct Asset {
    mime: &'static str,
    identity: Variant,
    gzip: Variant,
    br: Variant,
}
impl Asset {
    fn variant(&self, encoding: Encoding) -> Variant {
        match encoding {
            Encoding::Identity => self.identity,
            Encoding::Gzip => self.gzip,
            Encoding::Br => self.br,
        }
    }
    pub(super) fn respond(&self, headers: &HeaderMap) -> Response {
        let mut response = Response::builder()
            .header(header::CONTENT_TYPE, self.mime)
            .header(header::CACHE_CONTROL, "no-store")
            .header(header::CONTENT_SECURITY_POLICY, super::CSP)
            .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header(header::VARY, "Accept-Encoding");
        let Some(encoding) = negotiate(headers) else {
            return response
                .status(StatusCode::NOT_ACCEPTABLE)
                .body(Body::empty())
                .expect("static response headers");
        };
        let variant = self.variant(encoding);
        response = response.header(header::ETAG, variant.etag);
        if let Some(name) = encoding.name() {
            response = response.header(header::CONTENT_ENCODING, name);
        }
        if matches_etag(headers, variant.etag) {
            return response
                .status(StatusCode::NOT_MODIFIED)
                .body(Body::empty())
                .expect("static response headers");
        }
        response
            .status(StatusCode::OK)
            .header(header::CONTENT_LENGTH, variant.bytes.len().to_string())
            .body(Body::from(variant.bytes))
            .expect("static response headers")
    }
}
pub(super) static JS: Asset = Asset {
    mime: "text/javascript; charset=utf-8",
    identity: Variant {
        bytes: include_bytes!("../web/dashboard.js"),
        etag: JS_IDENTITY_ETAG,
    },
    gzip: Variant {
        bytes: include_bytes!("../web/dashboard.js.gz"),
        etag: JS_GZIP_ETAG,
    },
    br: Variant {
        bytes: include_bytes!("../web/dashboard.js.br"),
        etag: JS_BR_ETAG,
    },
};
pub(super) static CSS: Asset = Asset {
    mime: "text/css; charset=utf-8",
    identity: Variant {
        bytes: include_bytes!("../web/dashboard.css"),
        etag: CSS_IDENTITY_ETAG,
    },
    gzip: Variant {
        bytes: include_bytes!("../web/dashboard.css.gz"),
        etag: CSS_GZIP_ETAG,
    },
    br: Variant {
        bytes: include_bytes!("../web/dashboard.css.br"),
        etag: CSS_BR_ETAG,
    },
};

// RFC quality values have no more than three fractional digits.
fn quality(raw: &str) -> Option<u16> {
    let (whole, fraction) = raw.split_once('.').unwrap_or((raw, ""));
    if !matches!(whole, "0" | "1")
        || fraction.len() > 3
        || !fraction.bytes().all(|b| b.is_ascii_digit())
        || (whole == "1" && fraction.bytes().any(|b| b != b'0'))
    {
        return None;
    }
    let mut q = if whole == "1" { 1000 } else { 0 };
    for (index, digit) in fraction.bytes().enumerate() {
        q += u16::from(digit - b'0') * [100, 10, 1][index];
    }
    Some(q)
}
fn coding_quality(mut parts: std::str::Split<'_, char>) -> Option<u16> {
    let Some(parameter) = parts.next() else {
        return Some(1000);
    };
    let (key, value) = parameter.trim().split_once('=')?;
    if !key.trim().eq_ignore_ascii_case("q") || parts.next().is_some() {
        return None;
    }
    quality(value.trim())
}
fn minimum(slot: &mut Option<u16>, value: u16) {
    *slot = Some(slot.map_or(value, |previous| previous.min(value)));
}
fn negotiate(headers: &HeaderMap) -> Option<Encoding> {
    let (mut gzip, mut br, mut identity, mut wildcard) = (None, None, None, None);
    let mut wildcard_rejects_identity = false;
    for value in headers.get_all(header::ACCEPT_ENCODING).iter() {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for entry in value.split(',') {
            let mut parts = entry.trim().split(';');
            let name = parts.next().unwrap_or("").trim();
            let quality = coding_quality(parts);
            // A malformed or duplicate compressed coding must not override an
            // explicit refusal via wildcard. Malformed identity preferences
            // cannot prohibit the default identity representation.
            if name.eq_ignore_ascii_case("gzip") {
                minimum(&mut gzip, quality.unwrap_or(0));
            } else if name.eq_ignore_ascii_case("br") {
                minimum(&mut br, quality.unwrap_or(0));
            } else if name.eq_ignore_ascii_case("identity") {
                if let Some(q) = quality {
                    minimum(&mut identity, q);
                }
            } else if name == "*" {
                minimum(&mut wildcard, quality.unwrap_or(0));
                wildcard_rejects_identity |= quality == Some(0);
            }
        }
    }
    let br = br.or(wildcard).unwrap_or(0);
    let gzip = gzip.or(wildcard).unwrap_or(0);
    let best = if br >= gzip {
        (br, Encoding::Br)
    } else {
        (gzip, Encoding::Gzip)
    };
    let identity_allowed = identity.map_or(!wildcard_rejects_identity, |q| q > 0);
    if best.0 > 0 && !identity.is_some_and(|q| q > best.0) {
        return Some(best.1);
    }
    identity_allowed.then_some(Encoding::Identity)
}

// Weak If-None-Match comparison for selected representation on GET/HEAD.
// A quoted opaque tag can contain commas; do not split inside a tag.
fn matches_etag(headers: &HeaderMap, expected: &str) -> bool {
    for value in headers.get_all(header::IF_NONE_MATCH).iter() {
        let Ok(value) = value.to_str() else {
            continue;
        };
        let value = value.trim();
        if value == "*" {
            return true;
        }
        let mut quoted = false;
        let mut start = 0;
        let mut valid = true;
        let mut matched = false;
        for (index, byte) in value.bytes().enumerate() {
            if byte == b'"' {
                quoted = !quoted;
            } else if byte == b',' && !quoted {
                match compare_tag(&value[start..index], expected) {
                    Some(matches) => matched |= matches,
                    None => valid = false,
                }
                start = index + 1;
            }
        }
        if quoted {
            continue;
        }
        match compare_tag(&value[start..], expected) {
            Some(matches) => matched |= matches,
            None => valid = false,
        }
        if valid && matched {
            return true;
        }
    }
    false
}
fn compare_tag(token: &str, expected: &str) -> Option<bool> {
    let token = token.trim();
    let tag = token.strip_prefix("W/").unwrap_or(token);
    let opaque = tag.strip_prefix('"')?.strip_suffix('"')?;
    if opaque
        .bytes()
        .any(|byte| byte <= 0x20 || byte == b'"' || byte == 0x7f)
    {
        return None;
    }
    Some(tag == expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{relay::Relay, wire::secret};
    use sha2::{Digest, Sha256};

    #[tokio::test]
    async fn actual_dashboard_asset_negotiation_and_etags() {
        let relay = Relay::new(&secret()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, relay.router()).await.unwrap();
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .build()
            .unwrap();
        for (path, asset) in [("dashboard.js", &JS), ("dashboard.css", &CSS)] {
            let url = format!("http://{addr}/assets/{path}");
            for (accept, expected) in [
                (None, Some(Encoding::Identity)),
                (Some(""), Some(Encoding::Identity)),
                (Some("deflate"), Some(Encoding::Identity)),
                (Some("gzip, deflate, br"), Some(Encoding::Br)),
                (Some("GZIP"), Some(Encoding::Gzip)),
                (Some("gzip; q=0.7, br;q=0.6"), Some(Encoding::Gzip)),
                (Some("gzip;q=0, br;q=0"), Some(Encoding::Identity)),
                (Some("gzip;q=0, *;q=0.5"), Some(Encoding::Br)),
                (Some("br;q=0, *;q=1"), Some(Encoding::Gzip)),
                (Some("gzip;q=0, gzip;q=1, br;q=0"), Some(Encoding::Identity)),
                (Some("identity;q=1, gzip;q=0.7"), Some(Encoding::Identity)),
                (Some("gzip;q=1.5"), Some(Encoding::Identity)),
                (Some("gzip;q=.5"), Some(Encoding::Identity)),
                (Some("identity;q=invalid"), Some(Encoding::Identity)),
                (Some("*;q=invalid"), Some(Encoding::Identity)),
                (Some("identity;q=0, gzip"), Some(Encoding::Gzip)),
                (Some("identity;q=0, *;q=0"), None),
                (Some("*;q=0"), None),
                (Some("identity;q=0"), None),
            ] {
                let mut request = client.get(&url);
                if let Some(accept) = accept {
                    request = request.header(header::ACCEPT_ENCODING, accept);
                }
                let response = request.send().await.unwrap();
                assert_eq!(response.headers()[header::VARY], "Accept-Encoding");
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                assert_eq!(
                    response.headers()[header::CONTENT_SECURITY_POLICY],
                    super::super::CSP
                );
                assert_eq!(
                    response.headers()[header::X_CONTENT_TYPE_OPTIONS],
                    "nosniff"
                );
                if let Some(encoding) = expected {
                    let variant = asset.variant(encoding);
                    assert_eq!(response.status(), StatusCode::OK, "{accept:?}");
                    assert_eq!(response.headers()[header::CONTENT_TYPE], asset.mime);
                    assert_eq!(
                        response
                            .headers()
                            .get(header::CONTENT_ENCODING)
                            .map(|h| h.to_str().unwrap()),
                        encoding.name()
                    );
                    assert_eq!(response.headers()[header::ETAG], variant.etag);
                    assert_eq!(
                        variant.etag,
                        format!("\"{:x}\"", Sha256::digest(variant.bytes))
                    );
                    assert_eq!(
                        response.headers()[header::CONTENT_LENGTH],
                        variant.bytes.len().to_string()
                    );
                    assert_eq!(response.bytes().await.unwrap().as_ref(), variant.bytes);
                } else {
                    assert_eq!(response.status(), StatusCode::NOT_ACCEPTABLE, "{accept:?}");
                    assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
                    assert!(response.bytes().await.unwrap().is_empty());
                }
            }
            let identity_tag = asset.identity.etag;
            let br_tag = asset.br.etag;
            assert_ne!(identity_tag, br_tag);
            // Representation-specific conditional requests.
            let response = client
                .get(&url)
                .header(header::ACCEPT_ENCODING, "br")
                .header(header::IF_NONE_MATCH, identity_tag)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.bytes().await.unwrap().as_ref(), asset.br.bytes);
            for value in [
                br_tag.to_owned(),
                format!("W/{br_tag}"),
                format!("\"unrelated,tag\", W/{br_tag}"),
                "*".to_owned(),
            ] {
                let response = client
                    .get(&url)
                    .header(header::ACCEPT_ENCODING, "br")
                    .header(header::IF_NONE_MATCH, value)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
                assert_eq!(response.headers()[header::ETAG], br_tag);
                assert_eq!(response.headers()[header::CONTENT_ENCODING], "br");
                assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
                assert_eq!(response.headers()[header::VARY], "Accept-Encoding");
                assert_eq!(
                    response.headers()[header::CONTENT_SECURITY_POLICY],
                    super::super::CSP
                );
                assert!(!response.headers().contains_key(header::CONTENT_LENGTH));
                assert!(response.bytes().await.unwrap().is_empty());
            }
            let response = client
                .head(&url)
                .header(header::ACCEPT_ENCODING, "gzip")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_ENCODING], "gzip");
            assert_eq!(
                response.headers()[header::CONTENT_LENGTH],
                asset.gzip.bytes.len().to_string()
            );
            assert!(response.bytes().await.unwrap().is_empty());
        }
        // Compression negotiation is never applied to installer scripts or login HTML.
        for path in [
            "/",
            "/install/linux.sh",
            "/install/v0.1.0-preview.1/windows.ps1",
        ] {
            let response = client
                .get(format!("http://{addr}{path}"))
                .header(header::ACCEPT_ENCODING, "br,gzip")
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
            assert!(!response.headers().contains_key(header::ETAG));
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(
                response.headers()[header::CONTENT_SECURITY_POLICY],
                super::super::CSP
            );
        }
        task.abort();
    }
}
