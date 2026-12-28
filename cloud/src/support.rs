//! Independent local help and support workflow; never calls the upstream hosted service.
use crate::wire::{fail, ok};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use uuid::Uuid;
#[derive(Clone, Serialize, Deserialize)]
pub struct Case {
    pub id: Uuid,
    pub kind: String,
    pub query: String,
    pub viewed: Vec<String>,
    pub outcome: Option<Value>,
}
struct Article {
    id: &'static str,
    title: &'static str,
    summary: &'static str,
    tags: &'static str,
    text: &'static str,
}
const ARTICLES: &[Article] = &[
    Article {
        id: "pair-device",
        title: "Pair a device with AI Commander",
        summary: "Install the verified Rust agent, start it, match the code and authorize once.",
        tags: "pair code connect device login 配对 验证码 连接 登录",
        text: "For a self-hosted named HTTPS relay, verify the Linux x86-64 musl agent checksum first, install as a dedicated non-root account, specify the relay's exact canonical HTTPS origin and explicitly opt in with --allow-remote-https. Keep the private state outside the authorized file root. Run the installed agent remote command, then sign in to the independent relay's Google OIDC owner dashboard and verify the exact device name and pairing code before approving. Pairing codes expire after five minutes. A valid stored credential resumes the same device after restart; revoked credentials never re-pair automatically. Literal loopback HTTP and a test owner bearer are separate isolated fixture modes, not named production login. This does not connect to the vendor's hosted service.",
    },
    Article {
        id: "device-offline",
        title: "Troubleshoot an offline device",
        summary: "Inspect agent process, relay connectivity and device status instead of re-pairing blindly.",
        tags: "offline disconnected connection reconnect device network 在线 离线 无法 连接",
        text: "Use list_devices to identify the intended device by ID. Check the local installed agent process and exact relay origin. A stopped agent appears offline; running the same installed agent remote with its original private state restores the same identity if it has not been revoked. Transient transport failures retry with capped backoff. Certificate, hostname, identity or policy failure must be corrected without disabling TLS verification or falling back to plaintext. Do not clear credentials just to re-pair; an explicit stopped-device logout removes its credential only after server-confirmed revocation. If a call timed out, check get_tool_result using its exact ID rather than repeating a mutating operation.",
    },
    Article {
        id: "call-result",
        title: "Long-running MCP calls",
        summary: "Use call_id to retrieve background call status or results.",
        tags: "tool call result pending executing timeout request 超时 任务 查询 状态",
        text: "If a tool returns a call_id, use get_tool_result with that exact ID. list_remote_tool_calls lists retained deferred calls; pending or executing means the operation is not finished. Interrupted means the outcome could be uncertain: inspect the actual state before deciding whether a new operation is safe. Only a legacy approved terminal review uses its review_id as the exact call_id; the current relay cannot create new reviews. Do not resubmit a blocked or previously approved command. Results are bounded and retained separately from metadata-only audit in the private relay database. Retained call counts are not vendor monthly usage or billing quotas.",
    },
    Article {
        id: "permission-review",
        title: "Permission errors and review",
        summary: "Distinguish owner review from device-local file and exact command permissions.",
        tags: "permission denied blocked review write shell approval 权限 审批 拒绝 命令",
        text: "Remote access defaults to read-only and no approved shell commands. File writes require the device's explicitly selected --allow-write option. Use --allow-command for an exact locally approved command. Existing --review-command entries remain review-only and cannot run without a trusted one-time owner approval. Ordinary ChatGPT confirmation does not grant device-local permission. review_device_call keeps its exact-argument and original block-message validation, but currently returns review_unavailable without dispatching or creating any new pending review. The duplicate dashboard panel has been removed. A legacy review_id, if still in memory, is protected by the existing owner authentication and expiry and never bypasses local policy. Never retry a blocked command or expand local permissions merely to recover a blocked workflow. The device owner can inspect the existing local policy; remote set_config_value cannot expand it. This independent project does not claim the vendor's hosted approval implementation.",
    },
    Article {
        id: "legacy-linux",
        title: "Legacy Linux compatibility",
        summary: "Verified x86-64 static musl agent on an actual CentOS 7 Linux 3.10 guest kernel.",
        tags: "linux centos kernel glibc node js musl install old older 旧版 系统 安装",
        text: "The x86-64 Linux musl agent does not require Node.js, npm or a Rust installation and was exercised on an actual signed CentOS 7 Linux 3.10 guest kernel, including install, pairing, reconnect, upgrade and logout, with separate CJK-font validation. Download the intended successful GitHub Actions artifact and verify SHA256SUMS before use. Run as a dedicated non-root account with an authorized file root separated from private state. A functioning user-level systemd manager is optional; foreground remote works without it. Static linkage alone does not certify every old distribution, architecture or kernel, and Windows/macOS device support is not established.",
    },
];
pub(crate) fn project_repository() -> String {
    let configured = std::env::var("AIC_RELEASE_REPOSITORY")
        .ok()
        .or_else(|| option_env!("AIC_RELEASE_REPOSITORY").map(str::to_owned));
    configured
        .filter(|value| {
            let mut parts = value.split('/');
            let valid = |part: &str| {
                !part.is_empty()
                    && part.len() <= 100
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                    && !matches!(part, "." | "..")
            };
            parts.next().is_some_and(valid)
                && parts.next().is_some_and(valid)
                && parts.next().is_none()
        })
        .unwrap_or_else(|| "hctty27/ai-commander".to_owned())
}
fn doc_url(id: &str) -> String {
    format!(
        "https://github.com/{}/blob/main/docs/help/{id}.md",
        project_repository()
    )
}
pub struct Support {
    cases: HashMap<Uuid, Case>,
}
impl Support {
    pub fn new() -> Self {
        Self {
            cases: HashMap::new(),
        }
    }
    pub fn from_cases(cases: Vec<Case>) -> Self {
        Self {
            cases: cases.into_iter().map(|c| (c.id, c)).collect(),
        }
    }
    pub(crate) fn case_count(&self) -> usize {
        self.cases.len()
    }
    pub fn case(&self, id: Uuid) -> Option<&Case> {
        self.cases.get(&id)
    }
    fn clean(s: &str, max: usize) -> String {
        s.split_whitespace()
            .map(|w| {
                if w.contains('@')
                    || w.contains("://")
                    || w.starts_with('/')
                    || w.contains('\\')
                    || w.len() > 64
                {
                    "[redacted]"
                } else {
                    w
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
            .chars()
            .take(max)
            .collect()
    }
    pub fn call(&mut self, name: &str, a: &Value) -> (Value, Option<Uuid>) {
        match name {
            "search_remote_support" => {
                let kind = a["kind"].as_str().unwrap_or("");
                if !matches!(kind, "question" | "problem") {
                    return (fail("invalid support kind"), None);
                }
                let q = Self::clean(a["query"].as_str().unwrap_or(""), 200);
                if q.is_empty() {
                    return (fail("query required"), None);
                }
                let id = if let Some(s) = a["support_case_id"].as_str() {
                    let Ok(id) = s.parse::<Uuid>() else {
                        return (fail("invalid support_case_id"), None);
                    };
                    let Some(c) = self.cases.get_mut(&id) else {
                        return (fail("unknown support_case_id"), None);
                    };
                    if c.kind != kind {
                        return (fail("support kind mismatch"), None);
                    }
                    c.query = q.clone();
                    id
                } else {
                    if self.cases.len() >= 512 {
                        return (fail("support case retention limit"), None);
                    }
                    let id = Uuid::new_v4();
                    self.cases.insert(
                        id,
                        Case {
                            id,
                            kind: kind.into(),
                            query: q.clone(),
                            viewed: vec![],
                            outcome: None,
                        },
                    );
                    id
                };
                let lower = q.to_lowercase();
                let mut rows = ARTICLES
                    .iter()
                    .filter_map(|a| {
                        let hay = format!("{} {} {}", a.title, a.tags, a.summary).to_lowercase();
                        let score = lower
                            .split_whitespace()
                            .filter(|w| hay.contains(*w))
                            .count();
                        if score > 0 { Some((score, a)) } else { None }
                    })
                    .collect::<Vec<_>>();
                rows.sort_by_key(|r| std::cmp::Reverse(r.0));
                let articles=rows.into_iter().take(5).map(|(_,a)|json!({"article_id":a.id,"title":a.title,"summary":a.summary,"url":doc_url(a.id)})).collect::<Vec<_>>();
                (
                    json!({"content":[{"type":"text","text":if articles.is_empty(){"No matching independent AI Commander help article".into()}else{json!(articles).to_string()}}],"structuredContent":{"support_case_id":id,"articles":articles}}),
                    Some(id),
                )
            }
            "read_remote_support_article" => {
                let Some(article) = ARTICLES
                    .iter()
                    .find(|x| Some(x.id) == a["article_id"].as_str())
                else {
                    return (fail("unknown support article"), None);
                };
                let mut id = None;
                if let Some(s) = a["support_case_id"].as_str() {
                    let Ok(parsed) = s.parse::<Uuid>() else {
                        return (fail("invalid support_case_id"), None);
                    };
                    let Some(c) = self.cases.get_mut(&parsed) else {
                        return (fail("unknown support_case_id"), None);
                    };
                    if !c.viewed.contains(&article.id.to_owned()) {
                        c.viewed.push(article.id.to_owned());
                    }
                    id = Some(parsed);
                }
                (
                    json!({"content":[{"type":"text","text":article.text}],"structuredContent":{"article_id":article.id,"title":article.title,"url":doc_url(article.id)}}),
                    id,
                )
            }
            "report_remote_support_outcome" => {
                let Some(id) = a["support_case_id"].as_str().and_then(|s| s.parse().ok()) else {
                    return (fail("invalid support_case_id"), None);
                };
                let Some(c) = self.cases.get_mut(&id) else {
                    return (fail("unknown support case"), None);
                };
                if c.kind != "problem" {
                    return (fail("outcome is only for an actual support problem"), None);
                }
                let outcome = a["outcome"].as_str().unwrap_or("");
                if !matches!(outcome, "resolved" | "partially_resolved" | "still_blocked") {
                    return (fail("invalid outcome"), None);
                }
                let resolution = Self::clean(a["resolution"].as_str().unwrap_or(""), 800);
                if resolution.is_empty() {
                    return (fail("resolution required"), None);
                };
                let detail = a["outcome_detail"].as_str().filter(|x| {
                    matches!(
                        *x,
                        "instructions_failed"
                            | "instructions_unclear"
                            | "article_not_relevant"
                            | "resolved_by_other_means"
                            | "unknown"
                    )
                });
                let ids = a["attempted_article_ids"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_str)
                            .filter(|id| ARTICLES.iter().any(|a| a.id == *id))
                            .take(32)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                c.outcome = Some(
                    json!({"outcome":outcome,"resolution":resolution,"outcome_detail":detail,"attempted_article_ids":ids}),
                );
                (
                    ok(
                        "Outcome recorded for the independent AI Commander project; no vendor service contacted",
                    ),
                    Some(id),
                )
            }
            _ => (fail("unsupported support operation"), None),
        }
    }
}
