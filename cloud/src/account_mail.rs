//! Dormant transactional email transport. No production route constructs
//! this adapter yet. Verification/reset links use a fragment; GET never
//! consumes a secret and the browser must explicitly POST the token.
use crate::account_auth::{EmailAddress, PendingMail, Purpose};
use anyhow::{Context, Result, ensure};
use reqwest::{Client, Url, redirect::Policy};
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Clone, Copy)]
pub(crate) enum Locale {
    En,
    ZhCn,
}

pub(crate) struct MailRequest {
    idempotency: String,
    to: EmailAddress,
    subject: &'static str,
    text: Zeroizing<String>,
    html: Zeroizing<String>,
}
fn origin_url(raw: &str) -> Result<Url> {
    let url = Url::parse(raw)?;
    ensure!(
        url.scheme() == "https"
            && url.port_or_known_default() == Some(443)
            && url
                .host_str()
                .is_some_and(|host| host.contains('.') && host.parse::<std::net::IpAddr>().is_err())
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && url.username().is_empty()
            && url.password().is_none() && raw == url.origin().ascii_serialization(),
        "invalid public account origin"
    );
    Ok(url)
}
impl MailRequest {
    // Origin comes only from validated named server configuration, never Host
    // or request URL. All text and destination paths are fixed application
    // strings. The random URL-safe token is the only dynamic link component.
    pub(crate) fn render(origin: &str, pending: &PendingMail, locale: Locale) -> Result<Self> {
        let mut link = origin_url(origin)?;
        let (path, kind) = match pending.purpose() {
            Purpose::Signup => ("/account/verify", "signup"),
            Purpose::Reset => ("/account/reset", "reset"),
        };
        link.set_path(path);
        link.set_fragment(Some(&format!("token={}", pending.token())));
        let (lang, subject, heading, body, action, ignore) = match (pending.purpose(), locale) {
            (Purpose::Signup, Locale::En) => (
                "en",
                "Verify your AI Commander email",
                "Verify your email",
                "Verify this email address and choose your password. This link expires in 30 minutes.",
                "Verify email",
                "If you did not request this registration, ignore this message. No account has been created.",
            ),
            (Purpose::Reset, Locale::En) => (
                "en",
                "Reset your AI Commander password",
                "Reset your password",
                "Choose a new password. This link expires in 15 minutes.",
                "Reset password",
                "If you did not request a reset, ignore this email. Your password has not changed.",
            ),
            (Purpose::Signup, Locale::ZhCn) => (
                "zh-CN",
                "验证 AI Commander 邮箱",
                "验证邮箱",
                "请验证此邮箱，并设置你的登录密码。链接 30 分钟内有效。",
                "验证邮箱",
                "如果不是你发起的注册，请忽略此邮件。账号尚未创建。",
            ),
            (Purpose::Reset, Locale::ZhCn) => (
                "zh-CN",
                "重置 AI Commander 密码",
                "重置密码",
                "请设置新的登录密码。链接 15 分钟内有效。",
                "重置密码",
                "如果不是你发起的重置，请忽略此邮件。密码尚未改变。",
            ),
        };
        let text = Zeroizing::new(format!(
            "{heading}\n\n{body}\n\n{action}: {link}\n\n{ignore}\n"
        ));
        let html = Zeroizing::new(format!(
            "<!doctype html><html lang=\"{lang}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{subject}</title></head><body style=\"margin:24px;font-family:Arial,sans-serif;font-size:16px;line-height:1.5;color:#161616\"><main><h1 style=\"font-size:24px\">{heading}</h1><p>{body}</p><p><a style=\"display:inline-block;padding:14px 22px;background:#222;color:#fff;text-decoration:none;border-radius:8px\" href=\"{link}\">{action}</a></p><p>{ignore}</p></main></body></html>"
        ));
        Ok(Self {
            idempotency: format!("aic-account-{kind}-{}", pending.id()),
            to: pending.email().clone(),
            subject,
            text,
            html,
        })
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SendFailure {
    Transient,
    Permanent,
}
pub(crate) trait Mailer {
    async fn send_once(&self, mail: &MailRequest) -> std::result::Result<(), SendFailure>;
}
pub(crate) struct ResendMailer {
    client: Client,
    key: Zeroizing<String>,
    sender: EmailAddress,
    reply_to: Option<EmailAddress>,
}
impl ResendMailer {
    // No environment is accessed here. Future startup reads configured
    // secret/key/sender only after full tenant readiness; no default live
    // email account or arbitrary caller-supplied endpoints.
    pub(crate) fn new(
        key: String,
        sender: EmailAddress,
        reply_to: Option<EmailAddress>,
    ) -> Result<Self> {
        let key = Zeroizing::new(key);
        ensure!(
            (16..=256).contains(&key.len())
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invalid email provider credential"
        );
        let client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .context("email provider transport unavailable")?;
        Ok(Self {
            client,
            key,
            sender,
            reply_to,
        })
    }
}
impl Mailer for ResendMailer {
    async fn send_once(&self, mail: &MailRequest) -> std::result::Result<(), SendFailure> {
        let mut payload = serde_json::json!({
            "from":format!("AI Commander <{}>",self.sender.as_str()),
            "to":[mail.to.as_str()],
            "subject":mail.subject,
            "text":mail.text.as_str(),
            "html":mail.html.as_str()
        });
        if let Some(reply) = &self.reply_to {
            payload["reply_to"] = serde_json::json!(reply.as_str());
        }
        let response = self
            .client
            .post("https://api.resend.com/emails")
            .bearer_auth(self.key.as_str())
            .header("Idempotency-Key", &mail.idempotency)
            .json(&payload)
            .send()
            .await
            .map_err(|_| SendFailure::Transient)?;
        let code = response.status();
        // Do not log provider response bodies, recipient, message, key or
        // verification/reset URL. A successful response must contain a
        // bounded nonempty provider message id.
        if !code.is_success() {
            return Err(if code.as_u16() == 429 || code.is_server_error() {
                SendFailure::Transient
            } else {
                SendFailure::Permanent
            });
        }
        let mut response = response;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| SendFailure::Transient)? {
            if bytes.len() + chunk.len() > 64 * 1024 {
                return Err(SendFailure::Permanent);
            }
            bytes.extend_from_slice(&chunk);
        }
        let data: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| SendFailure::Transient)?;
        if !data
            .get("id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|id| !id.is_empty() && id.len() <= 128)
        {
            return Err(SendFailure::Transient);
        }
        Ok(())
    }
}
// The future request handler returns an indistinguishable generic response;
// delivery is a bounded background job. The caller must ensure the token is
// not expired, use only one bounded queue slot per challenge, and never
// persist the raw link to disk. Retry the SAME idempotency key and payload.
pub(crate) async fn send_bounded<M: Mailer>(
    mailer: &M,
    mail: &MailRequest,
    seconds_remaining: i64,
) -> std::result::Result<(), SendFailure> {
    let started = std::time::Instant::now();
    for attempt in 0..3 {
        if seconds_remaining < 11 || started.elapsed().as_secs() as i64 + 11 >= seconds_remaining {
            return Err(SendFailure::Permanent);
        }
        match tokio::time::timeout(Duration::from_secs(10), mailer.send_once(mail))
            .await
            .unwrap_or(Err(SendFailure::Transient))
        {
            Ok(()) => return Ok(()),
            Err(SendFailure::Permanent) => return Err(SendFailure::Permanent),
            Err(SendFailure::Transient) if attempt < 2 => {
                tokio::time::sleep(Duration::from_secs(1 << attempt)).await
            }
            Err(e) => return Err(e),
        }
    }
    Err(SendFailure::Transient)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account_auth::AccountStore;
    use std::sync::Mutex;
    struct Mock {
        seen: Mutex<Vec<(String, String, String)>>,
        fail_once: bool,
    }
    impl Mailer for Mock {
        async fn send_once(&self, mail: &MailRequest) -> std::result::Result<(), SendFailure> {
            let mut seen = self.seen.lock().unwrap();
            seen.push((
                mail.idempotency.clone(),
                mail.text.to_string(),
                mail.html.to_string(),
            ));
            if self.fail_once && seen.len() == 1 {
                Err(SendFailure::Transient)
            } else {
                Ok(())
            }
        }
    }
    #[tokio::test]
    async fn actual_bilingual_message_and_same_id_retry_no_network() {
        let mut conn = crate::storage::Connection::open_in_memory().unwrap();
        let mut store = AccountStore::open(&mut conn).unwrap();
        let email = EmailAddress::parse("synthetic@example.test").unwrap();
        let item = store
            .begin_mail(&email, Purpose::Signup, 2_000_000_000)
            .unwrap()
            .unwrap();
        for bad in [
            "http://example.test",
            "https://user@example.test",
            "https://example.test/path",
            "https://example.test:444",
            "https://example.test?x=y",
        ] {
            assert!(MailRequest::render(bad, &item, Locale::En).is_err());
        }
        let en = MailRequest::render("https://example.test", &item, Locale::En).unwrap();
        let zh = MailRequest::render("https://example.test", &item, Locale::ZhCn).unwrap();
        assert!(en.subject.contains("Verify"));
        assert!(zh.subject.contains("验证"));
        let link = format!("https://example.test/account/verify#token={}", item.token());
        assert!(en.text.contains(&link) && zh.html.contains(&link));
        assert!(!en.idempotency.contains(item.token()));
        assert_eq!(en.idempotency, zh.idempotency);
        let mock = Mock {
            seen: Mutex::new(Vec::new()),
            fail_once: true,
        };
        send_bounded(&mock, &en, 30).await.unwrap();
        let seen = mock.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], seen[1], "same body and idempotency on retry");
        println!(
            "ACCOUNT_ACTUAL bilingual fixed transactional link, bounded identical mock retry, no network"
        );
    }
}
