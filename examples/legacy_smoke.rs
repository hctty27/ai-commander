// Integration harness for the isolated legacy-kernel VM. Synthetic data only.
// Builds from existing dependencies and launches the actual relay and agent.
use ai_commander::wire::secret;
use anyhow::{Context, Result, ensure};
use reqwest::{Client, header::HeaderMap};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn check(label: &str, condition: bool) -> Result<()> {
    ensure!(condition, "{label}");
    println!("PASS {label}");
    Ok(())
}
fn read_line(c: &mut Process) -> Result<String> {
    let mut line = String::new();
    // Each launcher emits one line before waiting; no buffered future lines.
    let out = c.0.stdout.as_mut().context("child stdout unavailable")?;
    // Read exactly one line, so subsequent phase lines cannot be swallowed.
    let mut reader = BufReader::with_capacity(1, out);
    ensure!(reader.read_line(&mut line)? > 0, "child stopped: {line}");
    Ok(line)
}
struct Harness {
    client: Client,
    base: String,
    token: String,
    session: Option<String>,
    protocol: String,
    seq: u64,
}
impl Harness {
    async fn request(
        &self,
        path: &str,
        body: Option<Value>,
        auth: bool,
        mcp: bool,
    ) -> Result<(u16, HeaderMap, Value)> {
        let mut r = if let Some(body) = body {
            self.client.post(format!("{}{path}", self.base)).json(&body)
        } else {
            self.client.get(format!("{}{path}", self.base))
        };
        if auth {
            r = r.bearer_auth(&self.token);
        }
        if mcp {
            r = r
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", &self.protocol);
            if let Some(s) = &self.session {
                r = r.header("Mcp-Session-Id", s);
            }
        }
        let r = r.send().await?;
        let status = r.status().as_u16();
        let headers = r.headers().clone();
        let content = r.text().await?;
        let parsed = serde_json::from_str(&content).unwrap_or_else(|_| {
            content
                .lines()
                .filter_map(|l| l.strip_prefix("data:"))
                .filter_map(|l| serde_json::from_str::<Value>(l.trim()).ok())
                .filter(|v| v.get("result").is_some() || v.get("error").is_some())
                .last()
                .unwrap_or(Value::Null)
        });
        Ok((status, headers, parsed))
    }
    async fn rpc(&mut self, method: &str, params: Value) -> Result<Value> {
        self.seq += 1;
        let (status, h, v) = self
            .request(
                "/mcp",
                Some(json!({
                    "jsonrpc":"2.0","id":self.seq,"method":method,"params":params
                })),
                true,
                true,
            )
            .await?;
        if let Some(s) = h.get("Mcp-Session-Id") {
            self.session = Some(s.to_str()?.to_owned());
        }
        ensure!(
            status == 200 && v.get("result").is_some(),
            "MCP {method} failed ({status})"
        );
        Ok(v["result"].clone())
    }
    async fn call(&mut self, name: &str, args: Value) -> Result<Value> {
        let r = self
            .rpc("tools/call", json!({"name":name,"arguments":args}))
            .await?;
        if let Some(id) = r["structuredContent"]["call_id"].as_str() {
            for _ in 0..200 {
                let p = self
                    .rpc(
                        "tools/call",
                        json!({"name":"get_tool_result","arguments":{"call_id":id}}),
                    )
                    .await?;
                if !p["structuredContent"]["result"].is_null() {
                    return Ok(p["structuredContent"]["result"].clone());
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            anyhow::bail!("deferred call did not finish");
        }
        Ok(r)
    }
}
#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    ensure!(
        args.len() == 4,
        "usage: legacy_smoke SERVER AGENT EMPTY_TEST_DIRECTORY"
    );
    ensure!(unsafe { libc::geteuid() } != 0, "test must run as non-root");
    let root = Path::new(&args[3]);
    ensure!(
        root.is_absolute() && root.is_dir() && fs::read_dir(root)?.next().is_none(),
        "provide an empty absolute test directory"
    );
    let allowed = root.join("allowed");
    fs::create_dir(&allowed)?;
    fs::write(allowed.join("fixture.txt"), "legacy fixture\nsecond line\n")?;
    let utf16 = [0xff, 0xfe]
        .into_iter()
        .chain("你好\r\nworld".encode_utf16().flat_map(u16::to_le_bytes))
        .collect::<Vec<_>>();
    fs::write(allowed.join("utf16.txt"), utf16)?;

    fs::write(root.join("outside.txt"), "not authorized")?;
    std::os::unix::fs::symlink(root.join("outside.txt"), allowed.join("escape"))?;
    let owner = secret();
    let mut server = Process(
        Command::new(&args[1])
            .arg("127.0.0.1:0")
            .arg(root.join("relay.db"))
            .env("AIC_TEST_OWNER_TOKEN", &owner)
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let line = read_line(&mut server)?;
    let addr = line
        .split_whitespace()
        .find(|s| s.starts_with("127.0.0.1:"))
        .context("relay failed to listen")?;
    let mut h = Harness {
        client: Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(20))
            .build()?,
        base: format!("http://{addr}"),
        token: owner,
        session: None,
        protocol: "2025-11-25".into(),
        seq: 0,
    };
    check(
        "unauthenticated MCP denied",
        h.request(
            "/mcp",
            Some(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})),
            false,
            true,
        )
        .await?
        .0 == 401,
    )?;
    let installed = root.join("installed-agent");
    let state = installed.join("state");
    let digest = fs::read_to_string(Path::new(&args[2]).with_file_name("agent.sha256"))?
        .trim()
        .to_owned();
    let install_args = |prefix: &Path, digest: &str| -> Result<Vec<String>> {
        Ok(vec![
            "install".into(),
            "--prefix".into(),
            prefix.to_str().context("prefix")?.into(),
            "--sha256".into(),
            digest.into(),
            "--relay".into(),
            h.base.clone(),
            "--root".into(),
            allowed.to_str().context("root")?.into(),
            "--name".into(),
            "legacy-agent".into(),
            "--allow-write".into(),
            "--allow-command".into(),
            "printf 'legacy command\\n'".into(),
            "--allow-command".into(),
            "cat".into(),
            "--review-command".into(),
            "printf 'legacy reviewed command\\n'".into(),
        ])
    };
    let wrong = root.join("bad-install");
    let bad = Command::new(&args[2])
        .args(install_args(&wrong, &"0".repeat(64))?)
        .output()?;
    check(
        "legacy incorrect SHA-256 rejected without creating installation",
        !bad.status.success() && !wrong.exists(),
    )?;
    let setup = Command::new(&args[2])
        .args(install_args(&installed, &digest)?)
        .output()?;
    ensure!(
        setup.status.success(),
        "legacy install failed: {}",
        String::from_utf8_lossy(&setup.stderr)
    );
    let installed_bin = installed.join("agent");
    check(
        "legacy verified static install without Node or pairing side effect",
        installed_bin.is_file()
            && !state.join("credential.json").exists()
            && fs::metadata(&installed_bin)?.permissions().mode() & 0o777 == 0o700
            && fs::metadata(installed.join("launch.json"))?
                .permissions()
                .mode()
                & 0o777
                == 0o600,
    )?;
    let unit = Command::new(&installed_bin).arg("service").output()?;
    check(
        "legacy generated non-root service text without requiring systemd",
        unit.status.success() && String::from_utf8_lossy(&unit.stdout).contains("Restart=no"),
    )?;
    let mut agent = Process(
        Command::new(&installed_bin)
            .arg("remote")
            .stdout(Stdio::piped())
            .spawn()?,
    );
    let line = read_line(&mut agent)?;
    let code = line
        .trim()
        .strip_prefix("Pairing code: ")
        .context("agent failed to start pairing")?;
    check(
        "pair approval requires owner",
        h.request(
            "/device/approve",
            Some(json!({"user_code":code})),
            false,
            false,
        )
        .await?
        .0 == 401,
    )?;
    check(
        "actual agent paired",
        h.request(
            "/device/approve",
            Some(json!({"user_code":code})),
            true,
            false,
        )
        .await?
        .0 == 200,
    )?;
    check(
        "agent websocket ready",
        read_line(&mut agent)?.contains("Device ready"),
    )?;
    let (_, _, devices) = h.request("/devices", None, true, false).await?;
    let device = devices
        .as_array()
        .context("device list")?
        .iter()
        .find(|d| d["device_name"] == "legacy-agent" && d["status"] == "online")
        .context("device offline")?["id"]
        .clone();
    let hello=h.rpc("initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"legacy-smoke","version":"1.0"}})).await?;
    h.protocol = hello["protocolVersion"]
        .as_str()
        .context("protocol")?
        .to_owned();
    h.request(
        "/mcp",
        Some(json!({"jsonrpc":"2.0","method":"notifications/initialized"})),
        true,
        true,
    )
    .await?;
    check(
        "34 public MCP tools",
        h.rpc("tools/list", json!({})).await?["tools"]
            .as_array()
            .context("tool list")?
            .len()
            == 34,
    )?;
    let val = h
        .call("read_file", json!({"deviceId":device,"path":"fixture.txt"}))
        .await?;
    check(
        "actual MCP file read",
        val["content"][0]["text"]
            == "[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\nlegacy fixture\nsecond line",
    )?;
    let info = h
        .call(
            "get_file_info",
            json!({"deviceId":device,"path":"fixture.txt"}),
        )
        .await?;
    let info = info["content"][0]["text"]
        .as_str()
        .context("legacy metadata text")?;
    check(
        "legacy metadata line count and actual type",
        info.contains("lineCount: 2")
            && info.contains("appendPosition: 2")
            && info.contains("fileType: text"),
    )?;
    let utf = h
        .call(
            "read_file",
            json!({"deviceId":device,"path":"utf16.txt","offset":-1,"length":0}),
        )
        .await?;
    check(
        "legacy UTF-16 BOM tail",
        utf["content"][0]["text"] == "[Reading last 1 lines (total: 2 lines)]\n\nworld",
    )?;
    let config = h.call("get_config", json!({"deviceId":device})).await?;
    check(
        "legacy structured config and original limit",
        config["structuredContent"]["config"]["fileReadLineLimit"] == 1000
            && config["structuredContent"]["config"]["defaultShell"] == "/bin/sh",
    )?;
    let updated = h
        .call(
            "set_config_value",
            json!({"deviceId":device,"key":"fileReadLineLimit","value":"1"}),
        )
        .await?;
    let read = h
        .call("read_file", json!({"deviceId":device,"path":"fixture.txt"}))
        .await?;
    check(
        "legacy config persists real line-limit and governs read",
        updated["isError"] != true
            && read["content"][0]["text"]
                == "[Reading 1 lines from start (total: 2 lines, 1 remaining)]\n\nlegacy fixture"
            && state.join("preferences.json").exists(),
    )?;
    let reset = h
        .call(
            "set_config_value",
            json!({"deviceId":device,"key":"fileReadLineLimit","value":null}),
        )
        .await?;
    check(
        "legacy null resets and security scope stays immutable",
        reset["isError"] != true
            && h.call(
                "set_config_value",
                json!({"deviceId":device,"key":"allowedDirectories","value":["/"]}),
            )
            .await?["isError"]
                == true,
    )?;
    let start=h.call("start_search",json!({"deviceId":device,"path":"fixture.txt","pattern":"legacy","searchType":"content","contextLines":1,"maxResults":1})).await?;
    let session = start["structuredContent"]["sessionId"]
        .as_str()
        .context("legacy search session missing")?;
    let mut page = Value::Null;
    for _ in 0..50 {
        page = h
            .call(
                "get_more_search_results",
                json!({"deviceId":device,"sessionId":session,"offset":-2,"length":1}),
            )
            .await?;
        if page["structuredContent"]["isComplete"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    check(
        "legacy native search match and trailing context",
        page["structuredContent"]["outcome"] == "max_results"
            && page["structuredContent"]["totalMatches"] == 1
            && page["structuredContent"]["totalResults"] == 2
            && page["structuredContent"]["returnedCount"] == 2
            && page["content"][0]["text"]
                .as_str()
                .is_some_and(|t| t.contains("1 - legacy") && t.contains("2 · second line")),
    )?;
    check(
        "legacy native search refuses outside symlink",
        h.call(
            "start_search",
            json!({"deviceId":device,"path":"escape","pattern":"*"}),
        )
        .await?["isError"]
            == true,
    )?;
    let office: Value = serde_json::from_str(include_str!("../tests/office_search_fixture.json"))?;
    use base64::engine::general_purpose::STANDARD as OFFICE_B64;
    fs::write(
        allowed.join("sales.xlsx"),
        OFFICE_B64.decode(office["xlsx"].as_str().context("fixture xlsx")?)?,
    )?;
    fs::write(
        allowed.join("memo.docx"),
        OFFICE_B64.decode(office["docx"].as_str().context("fixture docx")?)?,
    )?;
    for (file, pattern, expected) in [
        (
            "sales.xlsx",
            "Needle Code",
            "Sales!Row1:1 - prefix Needle Code suffix",
        ),
        ("memo.docx", "中文关键词", "memo.docx:2 - 中文关键词"),
    ] {
        let start=h.call("start_search",json!({"deviceId":device,"path":file,"pattern":pattern,"searchType":"content","contextLines":0})).await?;
        let sid = start["structuredContent"]["sessionId"]
            .as_str()
            .context("legacy Office session missing")?;
        let mut page = Value::Null;
        for _ in 0..100 {
            page = h
                .call(
                    "get_more_search_results",
                    json!({"deviceId":device,"sessionId":sid,"offset":0,"length":10}),
                )
                .await?;
            if page["structuredContent"]["isComplete"] == true {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        check(
            &format!("legacy actual Office worker search {file}"),
            page["structuredContent"]["outcome"] == "completed"
                && page["structuredContent"]["totalMatches"] == 1
                && page["content"][0]["text"]
                    .as_str()
                    .is_some_and(|t| t.contains(expected)),
        )?;
    }
    check(
        "actual MCP file write",
        h.call(
            "write_file",
            json!({"deviceId":device,"path":"created.txt","content":"legacy write"}),
        )
        .await?["isError"]
            != true
            && fs::read_to_string(allowed.join("created.txt"))? == "legacy write",
    )?;
    check(
        "legacy PDF generation",
        h.call(
            "write_pdf",
            json!({"deviceId":device,"path":"legacy.pdf","content":"legacy PDF"}),
        )
        .await?["isError"]
            != true,
    )?;
    let pdf = h
        .call("read_file", json!({"deviceId":device,"path":"legacy.pdf"}))
        .await?;
    check(
        "legacy resource-limited PDF worker read",
        pdf["content"][1]["text"] == "<!-- Page: 1 -->\nlegacy PDF",
    )?;
    check(
        "legacy resource-limited PDF worker modifies pages",
        h.call("write_pdf",json!({"deviceId":device,"path":"legacy.pdf","content":[{"type":"insert","pageIndex":1,"markdown":"inserted PDF"}]})).await?["isError"] != true,
    )?;
    let pdf = h
        .call(
            "read_file",
            json!({"deviceId":device,"path":"legacy.pdf","offset":1}),
        )
        .await?;
    check(
        "legacy PDF worker read after page edit",
        pdf["content"][1]["text"] == "<!-- Page: 2 -->\ninserted PDF",
    )?;
    check(
        "legacy native Markdown PDF layout",
        h.call("write_pdf",json!({"deviceId":device,"path":"legacy-md.pdf","content":"# Heading\n\n**Bold** and *italic*.\n\n| A | B |\n|---|---|\n| One | Two |","options":{"pdf_options":{"format":"letter","landscape":true}}})).await?["isError"] != true
        && h.call("read_file",json!({"deviceId":device,"path":"legacy-md.pdf"})).await?["content"][1]["text"].as_str().is_some_and(|s| ["Heading","Bold","italic","One","Two"].iter().all(|v| s.contains(v))),
    )?;
    let front=h.call("write_pdf",json!({"deviceId":device,"path":"legacy-front.pdf","content":"---\ndocument_title: Legacy front\npdf_options: {format: a5, scale: 1.25, pageRanges: '2', path: ignored.pdf}\ndest: ignored.pdf\n---\nFirst page\n\n<div class=\"page-break\"></div>\n\nSelected page"})).await?;
    check(
        "legacy native YAML front matter and page range",
        front["isError"] != true,
    )?;
    let selected = h
        .call(
            "read_file",
            json!({"deviceId":device,"path":"legacy-front.pdf"}),
        )
        .await?;
    check(
        "legacy front matter public summary, selected page and ignored path",
        selected["content"][0]["text"] == "PDF file: legacy-front.pdf (1 pages) \n"
            && selected["content"][1]["text"]
                .as_str()
                .is_some_and(|t| t.contains("Selected page") && !t.contains("First page"))
            && !allowed.join("ignored.pdf").exists(),
    )?;
    // The frozen public PDF read omits title/author. Preserve the earlier
    // embedded-title assertion against the actual bounded agent worker.
    let front_bytes = fs::read(allowed.join("legacy-front.pdf"))?;
    let metadata_request = json!({
        "op": "Metadata",
        "pdf": STANDARD.encode(front_bytes)
    });
    let mut metadata_worker = Command::new(&installed_bin)
        .arg("--internal-pdf-worker")
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    metadata_worker
        .stdin
        .take()
        .context("legacy PDF metadata worker stdin")?
        .write_all(&serde_json::to_vec(&metadata_request)?)?;
    let metadata_output = metadata_worker.wait_with_output()?;
    ensure!(
        metadata_output.status.success(),
        "legacy PDF metadata worker failed"
    );
    let embedded: Value = serde_json::from_slice(&metadata_output.stdout)?;
    check(
        "legacy front matter title retained in actual bounded worker",
        embedded["status"] == "Ok"
            && embedded["result"]["isPdf"] == true
            && embedded["result"]["totalPages"] == 1
            && embedded["result"]["title"] == "Legacy front",
    )?;
    let chinese=h.call("write_pdf",json!({"deviceId":device,"path":"legacy-cjk.pdf","content":"# 中文标题\n\n你好 Rust，繁體字。**重点内容**。\n\n别名：㶷𤈎，不不。"})).await?;
    if std::path::Path::new("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc").exists() {
        check(
            "legacy native Unicode CJK generation",
            chinese["isError"] != true,
        )?;
        let read = h
            .call(
                "read_file",
                json!({"deviceId":device,"path":"legacy-cjk.pdf"}),
            )
            .await?;
        check(
            "legacy CJK embedded glyphs and mixed Unicode extraction",
            read["content"][1]["text"].as_str().is_some_and(|s| {
                [
                    "中文标题",
                    "你好 Rust，繁體字。",
                    "重点内容",
                    "㶷𤈎",
                    "不不",
                ]
                .iter()
                .all(|v| s.contains(v))
            }),
        )?;
    } else {
        check(
            "legacy missing Unicode font safely refuses and does not create PDF",
            chinese["isError"] == true && !allowed.join("legacy-cjk.pdf").exists(),
        )?;
    }
    // Frozen synthetic original PDF image fixture, first page only.
    use base64::{Engine, engine::general_purpose::STANDARD};
    let assets: Value = serde_json::from_str(include_str!("../tests/pdf_markdown_assets.json"))?;
    fs::write(
        allowed.join("legacy-local.png"),
        STANDARD.decode(assets["alpha_png"].as_str().context("legacy PNG fixture")?)?,
    )?;
    let md=h.call("write_pdf",json!({"deviceId":device,"path":"legacy-local-image.pdf","content":"Before image\n\n![图像](legacy-local.png)\n\nAfter image"})).await?;
    check(
        "legacy native Markdown authorized local PNG generation",
        md["isError"] != true,
    )?;
    let img = h
        .call(
            "read_file",
            json!({"deviceId":device,"path":"legacy-local-image.pdf"}),
        )
        .await?;
    check(
        "legacy generated PNG has actual WebP image and text",
        img["content"][1]["type"] == "image"
            && img["content"][1]["mimeType"] == "image/webp"
            && STANDARD
                .decode(
                    img["content"][1]["data"]
                        .as_str()
                        .context("legacy WebP bytes")?,
                )?
                .starts_with(b"RIFF")
            && img["content"][2]["text"]
                .as_str()
                .is_some_and(|t| t.contains("Before image") && t.contains("After image")),
    )?;
    check("legacy denies out-of-root Markdown image",h.call("write_pdf",json!({"deviceId":device,"path":"legacy-local-image.pdf","content":"![bad](../outside.png)"})).await?["isError"]==true)?;
    let reference: Value = serde_json::from_str(include_str!("../tests/pdf_images_fixture.json"))?;
    fs::write(
        allowed.join("embedded-images.pdf"),
        STANDARD.decode(reference["initial"].as_str().context("PDF image fixture")?)?,
    )?;
    let images = h
        .call(
            "read_file",
            json!({"deviceId":device,"path":"embedded-images.pdf","length":1}),
        )
        .await?;
    let blocks = images["content"].as_array().context("PDF image blocks")?;
    check(
        "legacy PDF worker emits four genuine WebP images",
        blocks
            .iter()
            .filter(|b| {
                b["type"] == "image"
                    && b["mimeType"] == "image/webp"
                    && b["data"]
                        .as_str()
                        .and_then(|s| STANDARD.decode(s).ok())
                        .is_some_and(|v| v.starts_with(b"RIFF") && v.get(8..12) == Some(b"WEBP"))
            })
            .count()
            == 4
            && blocks
                .last()
                .is_some_and(|x| x["text"] == "<!-- Page: 1 -->\nImages first page"),
    )?;
    check(
        "outside path denied",
        h.call(
            "read_file",
            json!({"deviceId":device,"path":"../outside.txt"}),
        )
        .await?["isError"]
            == true,
    )?;
    check(
        "outside symlink denied",
        h.call("read_file", json!({"deviceId":device,"path":"escape"}))
            .await?["isError"]
            == true,
    )?;
    check(
        "outside write denied",
        h.call(
            "write_file",
            json!({"deviceId":device,"path":"../outside.txt","content":"wrong"}),
        )
        .await?["isError"]
            == true
            && fs::read_to_string(root.join("outside.txt"))? == "not authorized",
    )?;
    check(
        "unapproved command denied",
        h.call(
            "start_process",
            json!({"deviceId":device,"command":"echo unapproved","timeout_ms":100}),
        )
        .await?["isError"]
            == true,
    )?;
    let reviewed_args = json!({
        "deviceId":device,"command":"printf 'legacy reviewed command\\n'","timeout_ms":1000
    });
    check(
        "legacy review-only command refuses a direct call",
        h.call("start_process", reviewed_args.clone()).await?["structuredContent"]["review_required"]
            == true,
    )?;
    let review = h
        .call(
            "review_device_call",
            json!({
                "tool_name":"start_process","arguments":reviewed_args.clone(),
                "client_error":"Command requires approval","summary":"Run legacy fixture once"
            }),
        )
        .await?;
    let review_id = review["structuredContent"]["review_id"]
        .as_str()
        .context("legacy review ID")?;
    let decision = json!({"review_id":review_id,"run":true});
    check(
        "legacy owner decision accepted",
        h.request("/review/decision", Some(decision.clone()), true, false)
            .await?
            .0
            == 200,
    )?;
    let approved = h
        .call("get_tool_result", json!({"call_id":review_id}))
        .await?;
    check(
        "legacy reviewed command runs once and exact output is retrievable",
        approved["content"][0]["text"]
            .as_str()
            .is_some_and(|s| s.contains("Initial output:\nlegacy reviewed command")),
    )?;
    check(
        "legacy review replay rejected and command remains review-only",
        h.request("/review/decision", Some(decision), true, false)
            .await?
            .0
            == 404
            && h.call("start_process", reviewed_args).await?["structuredContent"]["review_required"]
                == true,
    )?;
    let r = h
        .call(
            "start_process",
            json!({"deviceId":device,"command":"printf 'legacy command\\n'","timeout_ms":1000}),
        )
        .await?;
    let p = r["structuredContent"]["pid"]
        .as_u64()
        .context("legacy process pid")?;
    check(
        "approved actual process output",
        r["structuredContent"]["status"] == "finished"
            && r["content"][0]["text"]
                .as_str()
                .is_some_and(|s| s.contains("Initial output:\nlegacy command")),
    )?;
    let page = h
        .call(
            "read_process_output",
            json!({"deviceId":device,"pid":p,"offset":0,"length":1,"timeout_ms":0}),
        )
        .await?;
    check(
        "legacy terminal initial output does not consume cursor",
        page["content"][0]["text"].as_str().is_some_and(|s| {
            s.contains("Reading 1 new lines")
                && s.contains("legacy command")
                && s.contains("exit code 0")
        }),
    )?;
    let empty = h
        .call(
            "read_process_output",
            json!({"deviceId":device,"pid":p,"offset":0,"length":1,"timeout_ms":0}),
        )
        .await?;
    check(
        "legacy completed terminal retains exhausted cursor and exit",
        empty["content"][0]["text"].as_str().is_some_and(|s| {
            s.contains("No output in requested range") && s.contains("exit code 0")
        }),
    )?;
    check(
        "agent credential private",
        fs::metadata(state.join("credential.json"))?
            .permissions()
            .mode()
            & 0o777
            == 0o600,
    )?;
    let active = h
        .call(
            "start_process",
            json!({"deviceId":device,"command":"cat","timeout_ms":100}),
        )
        .await?;
    let active_pid = active["structuredContent"]["pid"]
        .as_u64()
        .context("legacy active process")?;
    let agent_pid = agent.0.id();
    server.0.kill()?;
    server.0.wait()?;
    for _ in 0..120 {
        if !Path::new(&format!("/proc/{active_pid}")).exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    check(
        "legacy agent survives relay outage and cleans old owned process",
        agent.0.try_wait()?.is_none() && !Path::new(&format!("/proc/{active_pid}")).exists(),
    )?;
    server = Process(
        Command::new(&args[1])
            .arg(h.base.trim_start_matches("http://"))
            .arg(root.join("relay.db"))
            .env("AIC_TEST_OWNER_TOKEN", &h.token)
            .stdout(Stdio::piped())
            .spawn()?,
    );
    ensure!(
        read_line(&mut server)?.contains("isolated preview"),
        "legacy relay restart"
    );
    let mut online = false;
    for _ in 0..150 {
        if let Ok((200, _, devices)) = h.request("/devices", None, true, false).await {
            if devices.as_array().is_some_and(|v| {
                v.iter()
                    .any(|d| d["id"] == device && d["status"] == "online")
            }) {
                online = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    check(
        "legacy automatic reconnect same device and same process",
        online && agent.0.id() == agent_pid && agent.0.try_wait()?.is_none(),
    )?;
    h.session = None;
    let hello=h.rpc("initialize",json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"legacy-reconnect","version":"1.0"}})).await?;
    h.protocol = hello["protocolVersion"]
        .as_str()
        .context("legacy reconnect protocol")?
        .to_owned();
    h.request(
        "/mcp",
        Some(json!({"jsonrpc":"2.0","method":"notifications/initialized"})),
        true,
        true,
    )
    .await?;
    check(
        "legacy real file read works after automatic reconnect",
        h.call("read_file", json!({"deviceId":device,"path":"fixture.txt"}))
            .await?["content"][0]["text"]
            == "[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\nlegacy fixture\nsecond line",
    )?;
    check(
        "legacy previous generation process ID no longer usable",
        h.call(
            "read_process_output",
            json!({"deviceId":device,"pid":active_pid}),
        )
        .await?["isError"]
            == true,
    )?;
    check(
        "shutdown accepted",
        h.call("shutdown", json!({"deviceId":device})).await?["isError"] != true,
    )?;
    let mut exited = false;
    for _ in 0..100 {
        if let Some(exit) = agent.0.try_wait()? {
            exited = exit.success();
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    check("agent exits cleanly", exited)?;
    let new_artifact = root.join("upgrade-artifact");
    fs::copy(&args[2], &new_artifact)?;
    fs::set_permissions(&new_artifact, fs::Permissions::from_mode(0o700))?;
    // An actual executable with different bytes; ELF permits trailing data.
    fs::OpenOptions::new()
        .append(true)
        .open(&new_artifact)?
        .write_all(b"isolated legacy upgrade identity")?;
    let new_digest = format!("{:x}", Sha256::digest(fs::read(&new_artifact)?));
    let old_credential = fs::read(state.join("credential.json"))?;
    let launch = installed.join("launch.json");
    let mut expected: Value = serde_json::from_slice(&fs::read(&launch)?)?;
    expected["sha256"] = json!(new_digest);
    let wrong = Command::new(&new_artifact)
        .arg("upgrade")
        .arg("--prefix")
        .arg(&installed)
        .arg("--sha256")
        .arg("0".repeat(64))
        .output()?;
    check(
        "legacy verified upgrade rejects wrong independent checksum",
        !wrong.status.success() && !installed.join(".upgrade.json").exists(),
    )?;
    let upgrade = Command::new(&new_artifact)
        .arg("upgrade")
        .arg("--prefix")
        .arg(&installed)
        .arg("--sha256")
        .arg(&new_digest)
        .output()?;
    check(
        "legacy actual static upgrade retains exact policy and local credential",
        upgrade.status.success()
            && format!("{:x}", Sha256::digest(fs::read(&installed_bin)?)) == new_digest
            && serde_json::from_slice::<Value>(&fs::read(&launch)?)? == expected
            && fs::read(state.join("credential.json"))? == old_credential
            && !installed.join(".upgrade.json").exists(),
    )?;
    let mut upgraded_agent = Process(
        Command::new(&installed_bin)
            .arg("remote")
            .stdout(Stdio::piped())
            .spawn()?,
    );
    check(
        "legacy upgraded installed binary reconnects without pairing",
        read_line(&mut upgraded_agent)?.contains("Device ready"),
    )?;
    let mut upgraded_online = false;
    for _ in 0..100 {
        if let Ok((200, _, devices)) = h.request("/devices", None, true, false).await {
            if devices.as_array().is_some_and(|v| {
                v.iter()
                    .any(|d| d["id"] == device && d["status"] == "online")
            }) {
                upgraded_online = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    check(
        "legacy upgraded real device retains identity and file capability",
        upgraded_online
            && h.call("read_file", json!({"deviceId":device,"path":"fixture.txt"}))
                .await?["content"][0]["text"]
                == "[Reading 2 lines from start (total: 2 lines, 0 remaining)]\n\nlegacy fixture\nsecond line",
    )?;
    check(
        "legacy upgraded device shutdown accepted",
        h.call("shutdown", json!({"deviceId":device})).await?["isError"] != true,
    )?;
    let mut exited = false;
    for _ in 0..100 {
        if let Some(exit) = upgraded_agent.0.try_wait()? {
            exited = exit.success();
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    check("legacy upgraded agent exits cleanly", exited)?;
    let removed = Command::new(&installed_bin).arg("uninstall").output()?;
    check(
        "legacy uninstall removes verified executable only and retains credential",
        removed.status.success()
            && !installed_bin.exists()
            && state.join("credential.json").exists()
            && installed.join("launch.json").exists(),
    )?;
    let logout = Command::new(&args[2])
        .arg("logout")
        .arg(&h.base)
        .arg(&allowed)
        .arg("--state-dir")
        .arg(&state)
        .output()?;
    check(
        "legacy confirmed self-logout after uninstall clears only the device credential",
        logout.status.success()
            && !state.join("credential.json").exists()
            && installed.join("launch.json").exists()
            && state.is_dir(),
    )?;
    check(
        "legacy confirmed revoked device absent from owner list",
        h.request("/devices", None, true, false)
            .await?
            .2
            .as_array()
            .is_some_and(|v| !v.iter().any(|d| d["id"] == device)),
    )?;
    println!("PASS isolated legacy integration completed");
    Ok(())
}
