// Synthetic credential-free public Google OIDC discovery diagnostic, no deployment or login.
use openidconnect::{AsyncHttpClient,HttpRequest,HttpResponse,IssuerUrl,core::CoreProviderMetadata};
use std::{future::Future,io,pin::Pin,time::Duration};
use url::Url;
fn report(e:&reqwest::Error) {
    use std::error::Error;
    let mut chain=String::new();
    let mut source=e.source();
    while let Some(err)=source { chain.push_str(&err.to_string().to_lowercase()); source=err.source(); }
    let category=if chain.contains("dns") || chain.contains("resolv") || chain.contains("name or service") { "dns" } else if chain.contains("cert") || chain.contains("tls") || chain.contains("handshake") { "tls" } else if e.is_timeout() { "timeout" } else if e.is_connect() { "connect" } else if e.is_body() { "body" } else { "other" };
    eprintln!("transport_failure category={category} timeout={} connect={} body={}",e.is_timeout(),e.is_connect(),e.is_body());
}
#[derive(Clone)]
struct GuardedHttp {
    http: reqwest::Client,
    mock_origin: Option<String>,
}
impl GuardedHttp {
    fn allowed(&self, u: &Url) -> bool {
        if !u.username().is_empty() || u.password().is_some() || u.fragment().is_some() {
            return false;
        }
        if let Some(origin) = &self.mock_origin {
            return u.origin().ascii_serialization() == *origin;
        }
        u.scheme() == "https"
            && u.port_or_known_default() == Some(443)
            && matches!(
                u.host_str(),
                Some("accounts.google.com" | "oauth2.googleapis.com" | "www.googleapis.com")
            )
    }
}
impl<'c> AsyncHttpClient<'c> for GuardedHttp {
    type Error = io::Error;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<HttpResponse, Self::Error>> + Send + 'c>>;
    fn call(&'c self, request: HttpRequest) -> Self::Future {
        Box::pin(async move {
            let (parts, body) = request.into_parts();
            let url = Url::parse(&parts.uri.to_string()).map_err(io::Error::other)?;
            if !self.allowed(&url) {
                return Err(io::Error::other("OIDC endpoint not allowlisted"));
            }
            eprintln!("request host={} path={}",url.host_str().unwrap_or(""),url.path());
            let mut r = self
                .http
                .request(parts.method, url)
                .headers(parts.headers)
                .body(body)
                .send()
                .await
                .map_err(|e| { report(&e); io::Error::other("OIDC transport failed") })?;
            let status = r.status();
            eprintln!("status={}",status.as_u16());
            let headers = r.headers().clone();
            let mut data = Vec::new();
            loop {
                match r
                    .chunk()
                    .await
                    .map_err(|e| { report(&e); io::Error::other("OIDC transport failed") })?
                {
                    Some(chunk) if data.len() + chunk.len() <= 1024 * 1024 => {
                        data.extend_from_slice(&chunk)
                    }
                    Some(_) => return Err(io::Error::other("OIDC response too large")),
                    None => break,
                }
            }
            let mut out = openidconnect::http::Response::builder()
                .status(status)
                .body(data)
                .map_err(io::Error::other)?;
            *out.headers_mut() = headers;
            Ok(out)
        })
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let transport=GuardedHttp { mock_origin:None,http:reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).no_proxy().connect_timeout(Duration::from_secs(3)).timeout(Duration::from_secs(8)).build()? };
    let start=std::time::Instant::now();
    let result=CoreProviderMetadata::discover_async(IssuerUrl::new("https://accounts.google.com".into())?,&transport).await;
    match result {
        Ok(meta) => { anyhow::ensure!(meta.issuer().as_str()=="https://accounts.google.com","issuer mismatch"); println!("PASS Google OIDC metadata+JWKS elapsed_ms={}", start.elapsed().as_millis()); Ok(()) },
        Err(_) => { eprintln!("FAIL OIDC discovery elapsed_ms={}", start.elapsed().as_millis()); anyhow::bail!("OIDC discovery failed; see bounded categorical diagnostics above") }
    }
}
