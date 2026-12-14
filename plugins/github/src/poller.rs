//! 第三方公开仓 ETag（`If-None-Match`）轮询器。
//!
//! 收到 `304 Not Modified` 时零流量解析、零配额消耗；首次轮询默认仅记录水位线避免历史事件刷屏。

use std::time::Duration;

use chrono::Utc;
use reqwest::{Client, StatusCode, Url};
use serde_json::{Value, json};
use thiserror::Error;

use crate::store::{GithubStore, StoreError, Subscription};
use crate::webhook::{ParsedGithubEvent, parse_webhook_event};

/// 默认 GitHub REST API 根地址（可通过环境变量 `GITHUB_API_BASE_URL` 覆盖用于 mock 测试）。
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

/// 轮询错误。
#[derive(Debug, Error)]
pub enum PollError {
    #[error("unsafe GITHUB_API_BASE_URL `{0}`: must be https:// or localhost http://")]
    UnsafeBaseUrl(String),
    #[error("HTTP error polling GitHub events: {0}")]
    Http(#[from] reqwest::Error),
    #[error("GitHub events API returned HTTP {status}")]
    UnexpectedStatus { status: u16 },
    #[error("store error: {0}")]
    Store(#[from] StoreError),
}

/// 单次仓库轮询结果。
#[derive(Debug)]
pub enum PollOutcome {
    /// `304 Not Modified`：无变更，零消耗。
    NotModified,
    /// 首次轮询建立水位线，不回放旧事件。
    Seeded {
        latest_event_id: Option<String>,
        etag: Option<String>,
    },
    /// 发现新事件（按时间从旧到新排序）。
    NewEvents {
        events: Vec<ParsedGithubEvent>,
        latest_event_id: String,
        etag: Option<String>,
    },
}

/// 构造禁止 HTTP 重定向的公开仓轮询专用客户端，防止 3xx 跳转至内网/元数据地址。
pub fn build_poller_http_client(timeout: Duration) -> Result<Client, reqwest::Error> {
    Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

/// 校验 `GITHUB_API_BASE_URL` 防止 SSRF：
/// - 必须为合法 URL，且禁止内嵌 `username`/`password`（拦截 `http://127.0.0.1@169.254.169.254`）；
/// - 禁止携带 query/fragment，避免拼接 `/repos/...` 时语义畸变；
/// - `https` 允许正常域名，`http` 仅允许精确 `host_str()` 为 `127.0.0.1`、`localhost` 或 `[::1]`。
pub fn validate_api_base_url(raw: &str) -> Result<String, PollError> {
    let trimmed = raw.trim();
    let parsed = Url::parse(trimmed).map_err(|_| PollError::UnsafeBaseUrl(raw.to_owned()))?;

    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(PollError::UnsafeBaseUrl(raw.to_owned()));
    }

    let Some(host) = parsed.host_str() else {
        return Err(PollError::UnsafeBaseUrl(raw.to_owned()));
    };

    let allowed = match parsed.scheme() {
        "https" => true,
        "http" => matches!(host, "127.0.0.1" | "localhost" | "[::1]"),
        _ => false,
    };
    if !allowed {
        return Err(PollError::UnsafeBaseUrl(raw.to_owned()));
    }

    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

/// 轮询单个公开仓库订阅的 `/repos/{owner}/{repo}/events`。
pub async fn poll_subscription(
    http: &Client,
    api_base: &str,
    store: &GithubStore,
    sub: &Subscription,
) -> Result<PollOutcome, PollError> {
    let base = validate_api_base_url(api_base)?;
    let url = format!("{base}/repos/{}/events?per_page=15", sub.repo_full_name);

    let mut req = http
        .get(&url)
        .header(reqwest::header::USER_AGENT, "Hx-qqbot-github-plugin/0.1")
        .header(reqwest::header::ACCEPT, "application/vnd.github+json");

    if let Some(etag) = sub.etag.as_deref().filter(|s| !s.is_empty()) {
        req = req.header(reqwest::header::IF_NONE_MATCH, etag);
    }

    let resp = req.send().await?;
    if resp.status() == StatusCode::NOT_MODIFIED {
        return Ok(PollOutcome::NotModified);
    }
    if !resp.status().is_success() {
        return Err(PollError::UnexpectedStatus {
            status: resp.status().as_u16(),
        });
    }

    let new_etag = resp
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let raw_events: Vec<Value> = resp.json().await?;
    let newest_id = raw_events
        .first()
        .and_then(|e| e.get("id"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);

    // 首次建标：仅记录 ETag 与最新事件 ID，避免把历史 15 条旧动态瞬间刷屏到群里。
    let Some(watermark) = sub.last_event_id.as_deref() else {
        store.update_poll_cursor(sub.id, new_etag.as_deref(), newest_id.as_deref())?;
        return Ok(PollOutcome::Seeded {
            latest_event_id: newest_id,
            etag: new_etag,
        });
    };

    let Some(latest_id) = newest_id else {
        store.update_poll_cursor(sub.id, new_etag.as_deref(), None)?;
        return Ok(PollOutcome::NotModified);
    };

    let mut fresh = Vec::new();
    let fallback_ts = Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    for item in &raw_events {
        let Some(eid) = item.get("id").and_then(Value::as_str) else {
            continue;
        };
        if eid == watermark {
            break;
        }
        if let Some(parsed) = convert_rest_event(&sub.repo_full_name, item, &fallback_ts) {
            if sub.accepts_event(&parsed.event_type) {
                fresh.push(parsed);
            }
        }
    }

    // REST /events 按时间倒序返回，反转为从旧到新推送以保证阅读顺序自然。
    fresh.reverse();
    store.update_poll_cursor(sub.id, new_etag.as_deref(), Some(&latest_id))?;

    Ok(PollOutcome::NewEvents {
        events: fresh,
        latest_event_id: latest_id,
        etag: new_etag,
    })
}

/// 将 GitHub REST Public Events 条目转换为标准 Webhook 形状并复用 [`parse_webhook_event`]。
fn convert_rest_event(repo: &str, item: &Value, fallback_ts: &str) -> Option<ParsedGithubEvent> {
    let rest_type = item.get("type").and_then(Value::as_str)?;
    let webhook_name = match rest_type {
        "PushEvent" => "push",
        "PullRequestEvent" => "pull_request",
        "IssuesEvent" => "issues",
        "IssueCommentEvent" => "issue_comment",
        "PullRequestReviewEvent" => "pull_request_review",
        "PullRequestReviewCommentEvent" => "pull_request_review_comment",
        "ReleaseEvent" => "release",
        "CreateEvent" => "create",
        _ => return None,
    };

    let mut payload = item.get("payload").cloned().unwrap_or_else(|| json!({}));
    let obj = payload.as_object_mut()?;
    obj.insert("repository".to_owned(), json!({ "full_name": repo }));
    if let Some(actor_login) = item.pointer("/actor/login").and_then(Value::as_str) {
        obj.entry("sender".to_owned())
            .or_insert_with(|| json!({ "login": actor_login }));
        if webhook_name == "push" {
            obj.entry("pusher".to_owned())
                .or_insert_with(|| json!({ "name": actor_login }));
            // Public Events PushEvent 用 `head` 表示最新 SHA、`sha` 表示单个 commit ID
            if let Some(head) = obj.get("head").cloned() {
                obj.entry("after".to_owned()).or_insert(head);
            }
            if let Some(commits) = obj.get_mut("commits").and_then(Value::as_array_mut) {
                for c in commits {
                    if let Some(cobj) = c.as_object_mut() {
                        if let Some(sha) = cobj.get("sha").cloned() {
                            cobj.entry("id".to_owned()).or_insert(sha);
                        }
                    }
                }
            }
        }
    }

    let ts = item
        .get("created_at")
        .and_then(Value::as_str)
        .unwrap_or(fallback_ts);
    parse_webhook_event(webhook_name, &payload, ts)
}
