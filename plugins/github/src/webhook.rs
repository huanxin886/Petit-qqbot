//! GitHub Webhook 解析（App Webhook & 单仓手工 Webhook）与 `X-Hub-Signature-256` 常量时间验签。

use std::collections::BTreeMap;

use base64::Engine as _;
use bot_rpc_schema::{HttpForwardParams, HttpForwardResult};
use chrono::Utc;
use hmac::{Hmac, Mac};
use qq_official_types::{CardSpec, CardTone, truncate_chars};
use serde_json::{Value, json};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::cards::{
    CommentCardData, IssueCardData, PrCardData, PushCardData, PushCommit, ReleaseAsset,
    ReleaseCardData, TagCardData, WorkflowCardData, build_comment_card, build_issue_card,
    build_pr_card, build_push_card, build_release_card, build_tag_card, build_workflow_card,
};
use crate::store::{GithubStore, ShortRefKind, StoreError, Subscription, SubscriptionSource};

type HmacSha256 = Hmac<Sha256>;

/// 默认订阅给宿主 `plugin.register` 的 GitHub App Webhook 事件名。
pub const DEFAULT_GITHUB_EVENTS: &[&str] = &[
    "push",
    "pull_request",
    "issues",
    "issue_comment",
    "pull_request_review",
    "pull_request_review_comment",
    "workflow_run",
    "release",
    "create",
];

/// 短 ID 预登记元数据。
#[derive(Debug, Clone)]
pub struct ShortRefSeed {
    pub kind: ShortRefKind,
    pub number: u64,
    pub comment_id: Option<u64>,
    pub html_url: String,
    pub title: String,
}

/// 标准化后的 GitHub 监控事件（供 App Webhook / 手工 Webhook / ETag 轮询三条通道复用）。
#[derive(Debug, Clone)]
pub struct ParsedGithubEvent {
    pub event_type: String,
    pub repo_full_name: String,
    pub tone: CardTone,
    pub digest_summary: String,
    pub html_url: Option<String>,
    pub short_ref_seed: Option<ShortRefSeed>,
    pub kind: ParsedEventKind,
}

/// 卡片渲染所需的细化事件数据。
#[derive(Debug, Clone)]
pub enum ParsedEventKind {
    Pr(PrCardData),
    Issue(IssueCardData),
    Comment(CommentCardData),
    Push(PushCardData),
    Workflow(WorkflowCardData),
    Release(ReleaseCardData),
    Tag(TagCardData),
}

impl ParsedGithubEvent {
    /// 写入（或复用）`short_refs` 并生成最终可发送的 [`CardSpec`]。
    pub fn materialize_card(
        &self,
        store: &GithubStore,
    ) -> Result<(Option<i64>, CardSpec), StoreError> {
        let short_id = match &self.short_ref_seed {
            Some(seed) => {
                let sref = store.get_or_create_short_ref(
                    &self.repo_full_name,
                    seed.kind,
                    seed.number,
                    seed.comment_id,
                    &seed.html_url,
                    &seed.title,
                )?;
                Some(sref.short_id)
            }
            None => None,
        };

        let card = match &self.kind {
            ParsedEventKind::Pr(data) => {
                let mut cloned = data.clone();
                cloned.short_id = short_id.unwrap_or(0);
                build_pr_card(&cloned)
            }
            ParsedEventKind::Issue(data) => {
                let mut cloned = data.clone();
                cloned.short_id = short_id.unwrap_or(0);
                build_issue_card(&cloned)
            }
            ParsedEventKind::Comment(data) => {
                let mut cloned = data.clone();
                cloned.short_id = short_id.unwrap_or(0);
                build_comment_card(&cloned)
            }
            ParsedEventKind::Push(data) => build_push_card(data),
            ParsedEventKind::Workflow(data) => build_workflow_card(data),
            ParsedEventKind::Release(data) => build_release_card(data),
            ParsedEventKind::Tag(data) => build_tag_card(data),
        };
        Ok((short_id, card))
    }
}

/// 使用 `HMAC-SHA256` + `subtle::ConstantTimeEq` 严格校验 GitHub `X-Hub-Signature-256` 请求头。
///
/// 必须传入未解析、未重编码的原始 HTTP Body 字节。
#[must_use]
pub fn verify_hub_signature_256(secret: &str, signature_header: &str, raw_body: &[u8]) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some(hex_part) = signature_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided) = hex::decode(hex_part) else {
        return false;
    };
    if provided.len() != 32 {
        return false;
    }
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(raw_body);
    let expected = mac.finalize().into_bytes();
    bool::from(expected.as_slice().ct_eq(provided.as_slice()))
}

/// 生成 `sha256=<hex>` 签名（供单测与本地回放辅助）。
#[must_use]
pub fn compute_hub_signature_256(secret: &str, raw_body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key size");
    mac.update(raw_body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// 校验并解析经 `http.forward` 收到的单仓手工 Webhook 请求（`POST /webhook/{sub_id}`）。
pub enum ManualWebhookVerdict {
    Accepted {
        subscription: Box<Subscription>,
        event: Option<Box<ParsedGithubEvent>>,
    },
    Rejected(HttpForwardResult),
}

pub fn verify_and_parse_manual_webhook(
    store: &GithubStore,
    req: &HttpForwardParams,
) -> ManualWebhookVerdict {
    if !req.method.eq_ignore_ascii_case("POST") {
        return ManualWebhookVerdict::Rejected(json_http_response(
            405,
            json!({ "error": "method not allowed" }),
        ));
    }

    let Some(sub_id) = extract_manual_sub_id(&req.path) else {
        return ManualWebhookVerdict::Rejected(json_http_response(
            404,
            json!({ "error": "webhook endpoint not found" }),
        ));
    };

    let sub = match store.get_subscription(sub_id) {
        Ok(Some(s)) if s.enabled && s.source == SubscriptionSource::ManualWebhook => s,
        Ok(_) => {
            return ManualWebhookVerdict::Rejected(json_http_response(
                404,
                json!({ "error": "subscription not found" }),
            ));
        }
        Err(_) => {
            return ManualWebhookVerdict::Rejected(json_http_response(
                500,
                json!({ "error": "storage error" }),
            ));
        }
    };

    let Some(secret) = sub.webhook_secret.as_deref().filter(|s| !s.is_empty()) else {
        return ManualWebhookVerdict::Rejected(json_http_response(
            401,
            json!({ "error": "webhook secret not configured" }),
        ));
    };

    let Ok(raw_body) = base64::engine::general_purpose::STANDARD.decode(&req.body_base64) else {
        return ManualWebhookVerdict::Rejected(json_http_response(
            400,
            json!({ "error": "invalid base64 body" }),
        ));
    };

    let Some(sig) = find_header(&req.headers, "x-hub-signature-256") else {
        return ManualWebhookVerdict::Rejected(json_http_response(
            401,
            json!({ "error": "missing X-Hub-Signature-256" }),
        ));
    };

    if !verify_hub_signature_256(secret, sig, &raw_body) {
        return ManualWebhookVerdict::Rejected(json_http_response(
            401,
            json!({ "error": "invalid webhook signature" }),
        ));
    }

    let Ok(payload) = serde_json::from_slice::<Value>(&raw_body) else {
        return ManualWebhookVerdict::Rejected(json_http_response(
            400,
            json!({ "error": "invalid JSON payload" }),
        ));
    };

    // 校验载荷中的仓库名与订阅绑定一致，防止共享/泄露 secret 被跨仓伪造推送。
    if let Some(repo) = payload
        .pointer("/repository/full_name")
        .and_then(Value::as_str)
    {
        if !repo.eq_ignore_ascii_case(&sub.repo_full_name) {
            return ManualWebhookVerdict::Rejected(json_http_response(
                403,
                json!({ "error": "repository mismatch" }),
            ));
        }
    }

    let event_name = find_header(&req.headers, "x-github-event").unwrap_or("ping");
    if event_name.eq_ignore_ascii_case("ping") {
        return ManualWebhookVerdict::Accepted {
            subscription: Box::new(sub),
            event: None,
        };
    }

    let ts = Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let parsed = parse_webhook_event(event_name, &payload, &ts).map(Box::new);
    ManualWebhookVerdict::Accepted {
        subscription: Box::new(sub),
        event: parsed,
    }
}

/// 构造 JSON 响应的 [`HttpForwardResult`]。
#[must_use]
pub fn json_http_response(status: u16, body: Value) -> HttpForwardResult {
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    let mut headers = BTreeMap::new();
    headers.insert(
        "content-type".to_owned(),
        "application/json; charset=utf-8".to_owned(),
    );
    HttpForwardResult {
        status,
        headers,
        body_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
    }
}

/// 解析 GitHub Webhook 事件 JSON 为统一 [`ParsedGithubEvent`]；不关注的 action 返回 `None`。
#[must_use]
pub fn parse_webhook_event(
    event_name: &str,
    payload: &Value,
    timestamp: &str,
) -> Option<ParsedGithubEvent> {
    let repo = payload
        .pointer("/repository/full_name")
        .and_then(Value::as_str)?
        .to_owned();
    match event_name {
        "push" => parse_push(&repo, payload, timestamp),
        "pull_request" => parse_pull_request(&repo, payload, timestamp),
        "issues" => parse_issues(&repo, payload, timestamp),
        "issue_comment" => parse_issue_comment(&repo, payload, timestamp),
        "pull_request_review" => parse_pr_review(&repo, payload, timestamp),
        "pull_request_review_comment" => parse_pr_review_comment(&repo, payload, timestamp),
        "workflow_run" => parse_workflow_run(&repo, payload, timestamp),
        "release" => parse_release(&repo, payload, timestamp),
        "create" => parse_create(&repo, payload, timestamp),
        _ => None,
    }
}

fn parse_release(repo: &str, p: &Value, ts: &str) -> Option<ParsedGithubEvent> {
    // `published` 同时覆盖正式版与预发布；忽略 created/released/prereleased 避免重复通知。
    if p.get("action").and_then(Value::as_str) != Some("published") {
        return None;
    }
    let rel = p.get("release")?;
    if rel.get("draft").and_then(Value::as_bool) == Some(true) {
        return None;
    }
    let tag_name = rel.get("tag_name").and_then(Value::as_str)?.to_owned();
    let name = rel
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let prerelease = rel
        .get("prerelease")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let author = rel
        .pointer("/author/login")
        .or_else(|| p.pointer("/sender/login"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let html_url = rel
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let target = rel
        .get("target_commitish")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let assets_count = rel
        .get("assets")
        .and_then(Value::as_array)
        .map_or(0, Vec::len);
    let assets: Vec<ReleaseAsset> = rel
        .get("assets")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .take(8)
        .map(|a| ReleaseAsset {
            name: a
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            size: a.get("size").and_then(Value::as_u64).unwrap_or(0),
            download_count: a.get("download_count").and_then(Value::as_u64).unwrap_or(0),
        })
        .collect();
    let body = rel
        .get("body")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(ToOwned::to_owned);
    let kind_label = if prerelease {
        "预发布"
    } else {
        "正式发布"
    };

    Some(ParsedGithubEvent {
        event_type: "release".to_owned(),
        repo_full_name: repo.to_owned(),
        tone: if prerelease {
            CardTone::Warning
        } else {
            CardTone::Success
        },
        digest_summary: format!("@{author} {kind_label} {tag_name}"),
        html_url: non_empty_owned(&html_url),
        short_ref_seed: None,
        kind: ParsedEventKind::Release(ReleaseCardData {
            repo: repo.to_owned(),
            tag_name,
            name,
            prerelease,
            author,
            target,
            assets_count,
            assets,
            body,
            html_url,
            timestamp: ts.to_owned(),
        }),
    })
}

fn parse_create(repo: &str, p: &Value, ts: &str) -> Option<ParsedGithubEvent> {
    if p.get("ref_type").and_then(Value::as_str) != Some("tag") {
        return None;
    }
    let tag_name = p.get("ref").and_then(Value::as_str)?.to_owned();
    if tag_name.is_empty() {
        return None;
    }
    let creator = p
        .pointer("/sender/login")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let default_branch = p
        .get("master_branch")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let html_url = format!("https://github.com/{repo}/releases/tag/{tag_name}");
    Some(ParsedGithubEvent {
        event_type: "create".to_owned(),
        repo_full_name: repo.to_owned(),
        tone: CardTone::Info,
        digest_summary: format!("@{creator} 创建了标签 {tag_name}"),
        html_url: Some(html_url.clone()),
        short_ref_seed: None,
        kind: ParsedEventKind::Tag(TagCardData {
            repo: repo.to_owned(),
            tag_name,
            creator,
            default_branch,
            html_url,
            timestamp: ts.to_owned(),
        }),
    })
}

fn parse_push(repo: &str, p: &Value, ts: &str) -> Option<ParsedGithubEvent> {
    let git_ref = p.get("ref").and_then(Value::as_str).unwrap_or("");
    let branch = git_ref
        .strip_prefix("refs/heads/")
        .unwrap_or(git_ref)
        .to_owned();
    let after = p.get("after").and_then(Value::as_str).unwrap_or("");
    let before = p.get("before").and_then(Value::as_str).unwrap_or("");
    let commits = p
        .get("commits")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    // Public Events 的 PushEvent 只剩 ref/before/head（不再返回 commits），
    // 只要 head SHA 可用就仍然出卡：提交列表与行级统计在交付前由 compare 接口补。
    if commits.is_empty() && !is_non_zero_sha(after) {
        return None;
    }
    let commit_count = commits.len();
    let pusher = p
        .pointer("/pusher/name")
        .or_else(|| p.pointer("/sender/login"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let head_sha_short = short_sha(after);
    let compare_url = p
        .get("compare")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        // 轮询通道与部分代发的 webhook 不带 `compare`，用 before...after 自行拼，保证卡片有跳转按钮。
        .unwrap_or_else(|| format!("https://github.com/{repo}/compare/{before}...{after}"));
    // Webhook 的每条提交带 added/removed/modified 路径清单：并集就是变更文件数，
    // 先当作 compare 不可用时的兜底值（行级增删在载荷里根本没有）。
    let changed_files = touched_files(commits);

    let preview: Vec<String> = commits
        .iter()
        .take(5)
        .map(|c| {
            let id = short_sha(c.get("id").and_then(Value::as_str).unwrap_or(""));
            let first_line = c
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("");
            format!("• {id} {}", truncate_chars(first_line, 64))
        })
        .collect();
    let commit_list: Vec<PushCommit> = commits
        .iter()
        .take(20)
        .map(|c| PushCommit {
            sha: short_sha(c.get("id").and_then(Value::as_str).unwrap_or("")),
            message: c
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .lines()
                .next()
                .unwrap_or("")
                .to_owned(),
            author: c
                .pointer("/author/username")
                .or_else(|| c.pointer("/author/name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        })
        .collect();
    let forced = p.get("forced").and_then(Value::as_bool).unwrap_or(false);

    let summary = if commit_count == 0 {
        format!("@{pusher} 向 {branch} 推送了新提交（{head_sha_short}）")
    } else {
        format!("@{pusher} 向 {branch} 推送了 {commit_count} 个提交（{head_sha_short}）")
    };
    Some(ParsedGithubEvent {
        event_type: "push".to_owned(),
        repo_full_name: repo.to_owned(),
        tone: CardTone::Info,
        digest_summary: summary,
        html_url: non_empty_owned(&compare_url),
        short_ref_seed: None,
        kind: ParsedEventKind::Push(PushCardData {
            repo: repo.to_owned(),
            branch,
            pusher,
            commit_count,
            head_sha_short,
            commits_preview: preview,
            commits: commit_list,
            forced,
            compare_url,
            timestamp: ts.to_owned(),
            before_sha: before.to_owned(),
            after_sha: after.to_owned(),
            additions: None,
            deletions: None,
            changed_files,
            files_truncated: false,
        }),
    })
}

/// 是否为可用的非全零 SHA（全零表示分支新建，compare 不接受这种 base）。
fn is_non_zero_sha(raw: &str) -> bool {
    !raw.is_empty() && !raw.chars().all(|c| c == '0')
}

/// 汇总一次 push 里所有提交触及的文件（并集），作为无 compare 数据时的文件数。
fn touched_files(commits: &[Value]) -> Option<u64> {
    let mut seen = std::collections::HashSet::new();
    for commit in commits {
        for key in ["added", "removed", "modified"] {
            if let Some(items) = commit.get(key).and_then(Value::as_array) {
                for item in items {
                    if let Some(path) = item.as_str() {
                        seen.insert(path);
                    }
                }
            }
        }
    }
    (!seen.is_empty()).then(|| u64::try_from(seen.len()).unwrap_or(u64::MAX))
}

fn parse_pull_request(repo: &str, p: &Value, ts: &str) -> Option<ParsedGithubEvent> {
    let action = p.get("action").and_then(Value::as_str)?;
    let pr = p.get("pull_request")?;
    let merged = pr.get("merged").and_then(Value::as_bool).unwrap_or(false);
    let draft = pr.get("draft").and_then(Value::as_bool).unwrap_or(false);

    let (tone, state_label, is_open, action_summary) = match action {
        "opened" => (
            CardTone::Info,
            if draft { "草稿" } else { "开启" },
            true,
            "创建了 PR",
        ),
        "reopened" => (CardTone::Info, "开启", true, "重新开启了 PR"),
        "ready_for_review" => (CardTone::Info, "开启", true, "标记 PR 为可评审"),
        "review_requested" => (CardTone::Warning, "评审", true, "请求评审 PR"),
        "closed" if merged => (CardTone::Merged, "已合并", false, "合并了 PR"),
        "closed" => (CardTone::Neutral, "已关闭", false, "关闭了 PR"),
        _ => return None,
    };

    let number = pr.get("number").and_then(Value::as_u64)?;
    let title = pr
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let html_url = pr
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let author = pr
        .pointer("/user/login")
        .or_else(|| p.pointer("/sender/login"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let head_ref = pr
        .pointer("/head/ref")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let base_ref = pr
        .pointer("/base/ref")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let additions = pr.get("additions").and_then(Value::as_u64);
    let deletions = pr.get("deletions").and_then(Value::as_u64);
    let changed_files = pr.get("changed_files").and_then(Value::as_u64);
    let body = pr
        .get("body")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    let summary_quote = format!("@{author} {action_summary}");
    let digest_summary = format!("PR #{number} {state_label}：{title} (@{author})");

    Some(ParsedGithubEvent {
        event_type: "pull_request".to_owned(),
        repo_full_name: repo.to_owned(),
        tone,
        digest_summary,
        html_url: non_empty_owned(&html_url),
        short_ref_seed: Some(ShortRefSeed {
            kind: ShortRefKind::Pr,
            number,
            comment_id: None,
            html_url: html_url.clone(),
            title: title.clone(),
        }),
        kind: ParsedEventKind::Pr(PrCardData {
            repo: repo.to_owned(),
            number,
            short_id: 0,
            title,
            state_label: state_label.to_owned(),
            tone,
            is_open,
            author,
            head_ref,
            base_ref,
            additions,
            deletions,
            changed_files,
            summary: Some(summary_quote),
            body,
            html_url,
            timestamp: ts.to_owned(),
        }),
    })
}

fn parse_issues(repo: &str, p: &Value, ts: &str) -> Option<ParsedGithubEvent> {
    let action = p.get("action").and_then(Value::as_str)?;
    let (tone, state_label, is_open) = match action {
        "opened" | "reopened" => (CardTone::Info, "开启", true),
        "closed" => (CardTone::Neutral, "已关闭", false),
        _ => return None,
    };
    let issue = p.get("issue")?;
    let number = issue.get("number").and_then(Value::as_u64)?;
    let title = issue
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let html_url = issue
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let author = issue
        .pointer("/user/login")
        .or_else(|| p.pointer("/sender/login"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let labels = extract_label_names(issue.get("labels"));
    let body = issue
        .get("body")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    Some(ParsedGithubEvent {
        event_type: "issues".to_owned(),
        repo_full_name: repo.to_owned(),
        tone,
        digest_summary: format!("Issue #{number} {state_label}: {title} (@{author})"),
        html_url: non_empty_owned(&html_url),
        short_ref_seed: Some(ShortRefSeed {
            kind: ShortRefKind::Issue,
            number,
            comment_id: None,
            html_url: html_url.clone(),
            title: title.clone(),
        }),
        kind: ParsedEventKind::Issue(IssueCardData {
            repo: repo.to_owned(),
            number,
            short_id: 0,
            title,
            state_label: state_label.to_owned(),
            tone,
            is_open,
            author,
            labels,
            body,
            html_url,
            timestamp: ts.to_owned(),
        }),
    })
}

fn parse_issue_comment(repo: &str, p: &Value, ts: &str) -> Option<ParsedGithubEvent> {
    if p.get("action").and_then(Value::as_str) != Some("created") {
        return None;
    }
    let issue = p.get("issue")?;
    let comment = p.get("comment")?;
    let number = issue.get("number").and_then(Value::as_u64)?;
    let is_pr = issue.get("pull_request").is_some();
    let title = issue
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let body = comment
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let html_url = comment
        .get("html_url")
        .or_else(|| issue.get("html_url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let author = comment
        .pointer("/user/login")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();

    Some(ParsedGithubEvent {
        event_type: "issue_comment".to_owned(),
        repo_full_name: repo.to_owned(),
        tone: CardTone::Info,
        digest_summary: format!("@{author} 评论了 #{number}：{}", truncate_chars(&body, 50)),
        html_url: non_empty_owned(&html_url),
        short_ref_seed: Some(ShortRefSeed {
            kind: if is_pr {
                ShortRefKind::Pr
            } else {
                ShortRefKind::Issue
            },
            number,
            comment_id: None,
            html_url: html_url.clone(),
            title: title.clone(),
        }),
        kind: ParsedEventKind::Comment(CommentCardData {
            repo: repo.to_owned(),
            number,
            short_id: 0,
            title,
            badge: "评论".to_owned(),
            tone: CardTone::Info,
            author,
            file_path: None,
            body,
            html_url,
            timestamp: ts.to_owned(),
        }),
    })
}

fn parse_pr_review(repo: &str, p: &Value, ts: &str) -> Option<ParsedGithubEvent> {
    if p.get("action").and_then(Value::as_str) != Some("submitted") {
        return None;
    }
    let pr = p.get("pull_request")?;
    let review = p.get("review")?;
    let state = review
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("commented");
    let body = review
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    if state.eq_ignore_ascii_case("commented") && body.trim().is_empty() {
        return None;
    }
    let (tone, badge) = match state.to_ascii_lowercase().as_str() {
        "approved" => (CardTone::Success, "已批准"),
        "changes_requested" => (CardTone::Warning, "需修改"),
        _ => (CardTone::Info, "评审"),
    };
    let number = pr.get("number").and_then(Value::as_u64)?;
    let title = pr
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let html_url = review
        .get("html_url")
        .or_else(|| pr.get("html_url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let author = review
        .pointer("/user/login")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();

    Some(ParsedGithubEvent {
        event_type: "pull_request_review".to_owned(),
        repo_full_name: repo.to_owned(),
        tone,
        digest_summary: format!("@{author} 提交了 PR #{number} {badge}"),
        html_url: non_empty_owned(&html_url),
        short_ref_seed: Some(ShortRefSeed {
            kind: ShortRefKind::Pr,
            number,
            comment_id: None,
            html_url: html_url.clone(),
            title: title.clone(),
        }),
        kind: ParsedEventKind::Comment(CommentCardData {
            repo: repo.to_owned(),
            number,
            short_id: 0,
            title,
            badge: badge.to_owned(),
            tone,
            author,
            file_path: None,
            body,
            html_url,
            timestamp: ts.to_owned(),
        }),
    })
}

fn parse_pr_review_comment(repo: &str, p: &Value, ts: &str) -> Option<ParsedGithubEvent> {
    if p.get("action").and_then(Value::as_str) != Some("created") {
        return None;
    }
    let pr = p.get("pull_request")?;
    let comment = p.get("comment")?;
    let number = pr.get("number").and_then(Value::as_u64)?;
    let comment_id = comment.get("id").and_then(Value::as_u64)?;
    let title = pr
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let body = comment
        .get("body")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let file_path = comment
        .get("path")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let html_url = comment
        .get("html_url")
        .or_else(|| pr.get("html_url"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let author = comment
        .pointer("/user/login")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();

    Some(ParsedGithubEvent {
        event_type: "pull_request_review_comment".to_owned(),
        repo_full_name: repo.to_owned(),
        tone: CardTone::Warning,
        digest_summary: format!(
            "@{author} 在 PR #{number} 添加了行内评注：{}",
            truncate_chars(&body, 48)
        ),
        html_url: non_empty_owned(&html_url),
        short_ref_seed: Some(ShortRefSeed {
            kind: ShortRefKind::ReviewComment,
            number,
            comment_id: Some(comment_id),
            html_url: html_url.clone(),
            title: title.clone(),
        }),
        kind: ParsedEventKind::Comment(CommentCardData {
            repo: repo.to_owned(),
            number,
            short_id: 0,
            title,
            badge: "行内评注".to_owned(),
            tone: CardTone::Warning,
            author,
            file_path,
            body,
            html_url,
            timestamp: ts.to_owned(),
        }),
    })
}

fn parse_workflow_run(repo: &str, p: &Value, ts: &str) -> Option<ParsedGithubEvent> {
    if p.get("action").and_then(Value::as_str) != Some("completed") {
        return None;
    }
    let run = p.get("workflow_run")?;
    let conclusion = run
        .get("conclusion")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let passed = match conclusion {
        "success" => true,
        "failure" | "timed_out" | "cancelled" | "action_required" => false,
        _ => return None,
    };
    let workflow_name = run
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("CI Workflow")
        .to_owned();
    let branch = run
        .get("head_branch")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let head_sha = run
        .get("head_sha")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_owned();
    let head_sha_short = short_sha(&head_sha);
    // run_id / run_attempt 供投递层做「同提交合并」与「GitHub 重投去重」；缺失时宽松降级为 None，不丢事件。
    let run_id = run.get("id").and_then(Value::as_u64);
    let run_attempt = run.get("run_attempt").and_then(Value::as_u64);
    let actor = run
        .pointer("/triggering_actor/login")
        .or_else(|| p.pointer("/sender/login"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let html_url = run
        .get("html_url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let tone = if passed {
        CardTone::Success
    } else {
        CardTone::Danger
    };
    let run_number = run.get("run_number").and_then(Value::as_u64);
    let event = run
        .get("event")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let duration_secs = match (
        run.get("run_started_at").and_then(Value::as_str),
        run.get("updated_at").and_then(Value::as_str),
    ) {
        (Some(a), Some(b)) => match (
            chrono::DateTime::parse_from_rfc3339(a),
            chrono::DateTime::parse_from_rfc3339(b),
        ) {
            (Ok(s), Ok(e)) => Some((e - s).num_seconds().max(0)),
            _ => None,
        },
        _ => None,
    };
    let commit_message = run
        .pointer("/head_commit/message")
        .or_else(|| run.get("display_title"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();

    Some(ParsedGithubEvent {
        event_type: "workflow_run".to_owned(),
        repo_full_name: repo.to_owned(),
        tone,
        digest_summary: format!("CI {workflow_name} {conclusion} · {branch} ({head_sha_short})"),
        html_url: non_empty_owned(&html_url),
        short_ref_seed: None,
        kind: ParsedEventKind::Workflow(WorkflowCardData {
            repo: repo.to_owned(),
            workflow_name,
            branch,
            head_sha,
            head_sha_short,
            run_id,
            run_attempt,
            conclusion: conclusion.to_owned(),
            passed,
            actor,
            html_url,
            timestamp: ts.to_owned(),
            run_number,
            event,
            duration_secs,
            commit_message,
        }),
    })
}

/// 从 JSON 数组提取 label 名称列表。
#[must_use]
pub fn extract_label_names(val: Option<&Value>) -> Vec<String> {
    val.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|item| {
            item.get("name")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
        })
        .collect()
}

fn extract_manual_sub_id(path: &str) -> Option<i64> {
    let trimmed = path.trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("/webhook/")
        .or_else(|| trimmed.strip_prefix("/ext/github/webhook/"))?;
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    rest.parse::<i64>().ok().filter(|&id| id > 0)
}

fn find_header<'a>(headers: &'a BTreeMap<String, String>, target: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(target))
        .map(|(_, v)| v.as_str())
}

fn short_sha(sha: &str) -> String {
    sha.chars().take(7).collect()
}

fn non_empty_owned(s: &str) -> Option<String> {
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}
