use ai_commander::agent_state::{Credential, Store};
use ai_commander::history::{HISTORY_TOOLS, History};
use ai_commander::{
    tools::Executor,
    wire::{Job, Reply, challenge, secret},
};
use anyhow::{Context, Result, ensure};
use futures_util::{SinkExt, StreamExt};
use reqwest::Url;
use serde_json::{Value, json};
use std::{path::Path, time::Duration};
use tokio_tungstenite::{
    connect_async_tls_with_config,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some(ai_commander::pdf_worker::MODE) {
        ensure!(
            std::env::args().count() == 2,
            "invalid internal worker arguments"
        );
        return ai_commander::pdf_worker::entry();
    }
    run()
}
#[tokio::main]
async fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let base = Url::parse(
        args.get(1)
            .context("agent BASE_URL TEST_ROOT DEVICE_NAME")?,
    )?;
    ensure!(
        matches!(base.scheme(), "http" | "https")
            && matches!(base.host_str(), Some("127.0.0.1" | "[::1]"))
            && base.username().is_empty()
            && base.password().is_none()
            && base.query().is_none()
            && base.fragment().is_none()
            && base.path() == "/",
        "isolated preview accepts loopback only"
    );
    ensure!(
        base.scheme() == "https" || !ai_commander::tls::explicit_ca(),
        "explicit TLS CA requires HTTPS; no plaintext fallback"
    );
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "run test agent as a dedicated non-root user"
    );
    let root = Executor::new(Path::new(args.get(2).context("missing test root")?))?
        .with_write(args.iter().skip(4).any(|s| s == "--allow-write"));
    let commands = args
        .windows(2)
        .filter(|a| a[0] == "--allow-command")
        .map(|a| a[1].clone())
        .collect();
    let root = root.with_commands(commands);
    let name = args.get(3).context("missing device name")?;
    let http = ai_commander::tls::http_builder(
        reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5)),
    )?
    .build()?;
    let store = args
        .windows(2)
        .find(|a| a[0] == "--state-dir")
        .map(|a| Store::open(Path::new(&a[1])))
        .transpose()?;
    let mut history = History::open(store.as_ref().map(Store::history_file))?;
    let previous = store
        .as_ref()
        .map(|s| s.load(base.as_str()))
        .transpose()?
        .flatten();
    let credential = if let Some(c) = previous {
        c
    } else {
        let verifier = secret();
        let p: Value = http
            .post(base.join("/device/start")?)
            .json(&json!({"name":name,"code_challenge":challenge(&verifier)}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        println!(
            "Pairing code: {}",
            p["user_code"].as_str().context("missing code")?
        );
        let device_code = p["device_code"].as_str().context("missing device code")?;
        let until = tokio::time::Instant::now() + Duration::from_secs(300);
        let c = loop {
            ensure!(tokio::time::Instant::now() < until, "pairing expired");
            tokio::time::sleep(Duration::from_secs(2)).await;
            let r = http
                .post(base.join("/device/poll")?)
                .json(&json!({"device_code":device_code,"code_verifier":verifier}))
                .send()
                .await?;
            if r.status().as_u16() == 409 {
                continue;
            }
            let v: Value = r.error_for_status()?.json().await?;
            break Credential {
                relay: base.to_string(),
                device_id: serde_json::from_value(v["device_id"].clone())?,
                device_token: v["device_token"]
                    .as_str()
                    .context("missing device token")?
                    .to_owned(),
            };
        };
        if let Some(store) = &store {
            store.save(&c)?;
        }
        c
    };
    let mut u = base.join("/agent")?;
    u.set_scheme(if base.scheme() == "https" {
        "wss"
    } else {
        "ws"
    })
    .map_err(|_| anyhow::anyhow!("invalid scheme"))?;
    let mut request = u.as_str().into_client_request()?;
    let mut auth = HeaderValue::from_str(&format!("Bearer {}", credential.device_token))?;
    auth.set_sensitive(true);
    request.headers_mut().insert("authorization", auth);
    let (mut socket, _) = connect_async_tls_with_config(
        request,
        None,
        false,
        ai_commander::tls::websocket_connector()?,
    )
    .await?;
    let ready = socket.next().await.context("relay disconnected")??;
    let Message::Text(ready) = ready else {
        anyhow::bail!("bad handshake")
    };
    ensure!(
        {
            let v: Value = serde_json::from_str(&ready)?;
            v["status"] == "ready"
                && v["device_id"].as_str() == Some(credential.device_id.to_string().as_str())
        },
        "relay did not confirm device"
    );
    println!("Device ready (isolated test agent)");
    while let Some(m) = socket.next().await {
        match m? {
            Message::Text(t) => {
                let job: Job = serde_json::from_str(&t)?;
                let started = std::time::Instant::now();
                let r = Reply {
                    id: job.id,
                    result: match job.tool.as_str() {
                        "ping" => ai_commander::wire::ok("pong"),
                        "shutdown" => ai_commander::wire::ok("Remote agent shutdown requested"),
                        name if HISTORY_TOOLS.contains(&name) => history.call(name, &job.args),
                        "read_file" if job.args["isUrl"].as_bool().unwrap_or(false) => {
                            ai_commander::url_read::read(&job.args).await
                        }
                        _ => root.invoke(&job.tool, &job.args),
                    },
                };
                if let Err(e) = history.record(&job.tool, &job.args, &r.result, started.elapsed()) {
                    eprintln!("Local history could not be persisted: {e}");
                }
                socket
                    .send(Message::Text(serde_json::to_string(&r)?.into()))
                    .await?
            }
            Message::Ping(p) => socket.send(Message::Pong(p)).await?,
            Message::Close(_) => break,
            _ => {}
        }
    }
    Ok(())
}
