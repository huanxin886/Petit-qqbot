//! GitHub 受控用户代理写操作、高危二次确认、OAuth token 自动刷新与只读白名单代理。

use bot_core::{
    GithubAccountRecord, GithubConfirmationRecord, random_hex, sha256_hex, unix_to_rfc3339,
};
use bot_rpc_schema::{
    GithubAsUserActionResult, GithubInstallationRequestParams, GithubUserAction, MergeMethod,
};
use chrono::Utc;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{
    GITHUB_API_VERSION, GithubIdentityService, InstallationResponse, OauthTokenResponse,
    TOKEN_REFRESH_MARGIN_SECS, USER_AGENT, UserActionOutcome, parse_oauth_token_response,
    parse_scope_list, percent_encode,
};
use crate::error::GithubIdentityError;
use crate::pages::mask_openid;

impl GithubIdentityService {
    /// 以已绑定 QQ 用户本人的 GitHub 身份执行受控动作（高危写动作强制二次确认）。
    pub async fn as_user_action(
        &self,
        plugin_id: &str,
        bot_id: &str,
        actor_openid: &str,
        action: &GithubUserAction,
        confirmation_token: Option<&str>,
    ) -> Result<UserActionOutcome, GithubIdentityError> {
        self.ensure_enabled()?;
        validate_user_action_segments(action)?;

        let link = self
            .store
            .get_github_binding(bot_id, actor_openid)
            .await?
            .ok_or(GithubIdentityError::NotBound)?;

        let now = Utc::now().timestamp();
        let summary = format_action_summary(action);

        if action.is_high_risk() {
            let canonical_action = serde_json::to_string(action).map_err(|e| {
                GithubIdentityError::Config(format!("failed to serialize action: {e}"))
            })?;

            match confirmation_token.map(str::trim).filter(|s| !s.is_empty()) {
                None => {
                    let token = format!("cfm_{}", random_hex(24)?);
                    let token_hash = sha256_hex(token.as_bytes());
                    let ttl = self.config.confirm_ttl_secs.max(30);
                    let exp = now.saturating_add(i64::try_from(ttl).unwrap_or(300));
                    self.store
                        .create_action_confirmation(GithubConfirmationRecord {
                            token_hash,
                            bot_id: bot_id.to_owned(),
                            actor_openid: actor_openid.to_owned(),
                            plugin_id: plugin_id.to_owned(),
                            github_id: link.account.github_id,
                            action_json: canonical_action,
                            summary: summary.clone(),
                            expires_at: exp,
                            consumed_at: None,
                        })
                        .await?;

                    self.audit(
                        "plugin",
                        plugin_id,
                        Some(bot_id),
                        "github.confirmation_requested",
                        &summary,
                        "pending",
                        Some(json!({ "actor_openid": mask_openid(actor_openid) })),
                    )
                    .await;

                    return Ok(UserActionOutcome::NeedsConfirmation {
                        needs_confirmation: true,
                        confirmation_token: token,
                        summary,
                        expires_at: unix_to_rfc3339(exp),
                    });
                }
                Some(tok) => {
                    let token_hash = sha256_hex(tok.as_bytes());
                    let verified = self
                        .store
                        .consume_action_confirmation(
                            &token_hash,
                            bot_id,
                            actor_openid,
                            plugin_id,
                            link.account.github_id,
                            &canonical_action,
                            now,
                        )
                        .await?;
                    if verified.is_none() {
                        self.audit(
                            "plugin",
                            plugin_id,
                            Some(bot_id),
                            "github.confirmation_rejected",
                            &summary,
                            "denied",
                            Some(json!({ "actor_openid": mask_openid(actor_openid) })),
                        )
                        .await;
                        return Err(GithubIdentityError::InvalidConfirmation);
                    }
                }
            }
        }

        let access_token = self.resolve_fresh_access_token(&link.account, now).await?;
        let actor_login = link.account.github_login.clone();
        let exec_res = self
            .dispatch_github_action(access_token.as_str(), action)
            .await;
        drop(access_token);

        match exec_res {
            Ok((status, data)) => {
                self.audit(
                    "qq_user",
                    actor_openid,
                    Some(bot_id),
                    "github.as_user_action",
                    &summary,
                    &format!("http_{status}"),
                    Some(json!({ "plugin_id": plugin_id, "actor_login": actor_login })),
                )
                .await;
                Ok(UserActionOutcome::Executed(GithubAsUserActionResult {
                    status,
                    data,
                    actor_login: Some(actor_login),
                }))
            }
            Err(err) => {
                self.audit(
                    "qq_user",
                    actor_openid,
                    Some(bot_id),
                    "github.as_user_action",
                    &summary,
                    "error",
                    Some(json!({ "plugin_id": plugin_id, "error": err.to_string() })),
                )
                .await;
                Err(err)
            }
        }
    }

    /// 面向 JSON-RPC `github.as_user_action` 的便捷包装：需要二次确认时直接返回
    /// [`GithubIdentityError::ConfirmationRequired`]（对应 `-32014`）。
    pub async fn execute_as_user_action_rpc(
        &self,
        plugin_id: &str,
        bot_id: &str,
        actor_openid: &str,
        action: &GithubUserAction,
        confirmation_id: Option<&str>,
    ) -> Result<GithubAsUserActionResult, GithubIdentityError> {
        match self
            .as_user_action(plugin_id, bot_id, actor_openid, action, confirmation_id)
            .await?
        {
            UserActionOutcome::Executed(res) => Ok(res),
            UserActionOutcome::NeedsConfirmation {
                confirmation_token,
                summary,
                expires_at,
                ..
            } => Err(GithubIdentityError::ConfirmationRequired {
                confirmation_token,
                summary,
                expires_at,
            }),
        }
    }

    /// 由原发起者主动取消挂起的高危操作二次确认令牌。
    pub async fn cancel_confirmation(
        &self,
        bot_id: &str,
        actor_openid: &str,
        confirmation_token: &str,
    ) -> Result<bool, GithubIdentityError> {
        let hash = sha256_hex(confirmation_token.trim().as_bytes());
        let ok = self
            .store
            .cancel_action_confirmation(&hash, bot_id, actor_openid, Utc::now().timestamp())
            .await?;
        Ok(ok)
    }

    /// 受控白名单只读代理（仅允许 `/repos/` 或 `/orgs/` 相对路径，禁止 `..` / 绝对 URL 防 SSRF），
    /// 原生支持 `If-None-Match` ETag 与 `304 Not Modified`。
    ///
    /// **鉴权边界**：显式传入的 `installation_token` 优先；未传入时用宿主 App 私钥
    /// 签发 JWT 换取 installation access token（见 [`super::app_token`]），这样私有仓库
    /// 也能读（如 `example-org/petit-qqbot` 匿名请求一律 404）。App 未配置或签发失败时
    /// 回退为匿名公开读，**绝不伪造已鉴权**。
    pub async fn installation_request(
        &self,
        params: &GithubInstallationRequestParams,
        if_none_match: Option<&str>,
        installation_token: Option<&str>,
    ) -> Result<InstallationResponse, GithubIdentityError> {
        self.ensure_enabled()?;
        let method_upper = params.method.trim().to_ascii_uppercase();
        let method = match method_upper.as_str() {
            "GET" => Method::GET,
            "HEAD" => Method::HEAD,
            other => return Err(GithubIdentityError::MethodNotAllowed(other.to_owned())),
        };

        validate_installation_path(&params.path)?;

        let bearer = self
            .read_bearer_token(&params.owner, params.repo.as_deref(), installation_token)
            .await;

        let api_base = self.config.api_base_url.trim_end_matches('/');
        let url = format!("{api_base}{}", params.path);
        let mut req = self
            .http
            .request(method, &url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION);

        if let Some(query) = &params.query {
            req = req.query(query);
        }
        if let Some(etag) = if_none_match.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header(reqwest::header::IF_NONE_MATCH, etag);
        }
        if let Some(tok) = bearer.as_deref() {
            req = req.bearer_auth(tok);
        }

        let resp = req.send().await?;
        let status = resp.status();
        let etag = resp
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        if status == StatusCode::NOT_MODIFIED {
            return Ok(InstallationResponse {
                status: 304,
                data: Value::Null,
                etag,
                not_modified: true,
            });
        }

        let text = resp.text().await?;
        let data = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or(Value::String(text))
        };

        Ok(InstallationResponse {
            status: status.as_u16(),
            data,
            etag,
            not_modified: false,
        })
    }

    async fn resolve_fresh_access_token(
        &self,
        account: &GithubAccountRecord,
        now: i64,
    ) -> Result<Zeroizing<String>, GithubIdentityError> {
        let needs_refresh = account
            .expires_at
            .is_some_and(|exp| exp <= now.saturating_add(TOKEN_REFRESH_MARGIN_SECS));

        if needs_refresh && account.refresh_token_enc.is_some() {
            // 按 `github_id` 串行化 token 刷新，防止同一账号并发双刷新触发一次性 refresh_token 失效。
            let lock = self.refresh_lock_for(account.github_id);
            let _guard = lock.lock().await;

            // 双重检查：持锁后从数据库重读最新记录，若已被前序并发请求刷新则直接复用。
            let latest = self
                .store
                .get_github_account(account.github_id)
                .await?
                .unwrap_or_else(|| account.clone());
            let check_now = Utc::now().timestamp().max(now);
            let still_needs_refresh = latest
                .expires_at
                .is_some_and(|exp| exp <= check_now.saturating_add(TOKEN_REFRESH_MARGIN_SECS));
            if !still_needs_refresh {
                return Ok(self.cipher.decrypt_str(&latest.access_token_enc)?);
            }

            if let Some(refresh_enc) = &latest.refresh_token_enc {
                let refresh_plain = self.cipher.decrypt_str(refresh_enc)?;
                let refreshed = self.refresh_oauth_token(refresh_plain.as_str()).await?;
                drop(refresh_plain);

                let new_access = Zeroizing::new(refreshed.access_token);
                let new_refresh = refreshed.refresh_token.map(Zeroizing::new);
                let new_access_enc = self.cipher.encrypt_str(new_access.as_str())?;
                let new_refresh_enc = match &new_refresh {
                    Some(rt) if !rt.is_empty() => Some(self.cipher.encrypt_str(rt.as_str())?),
                    _ => Some(refresh_enc.clone()),
                };
                let new_exp = refreshed
                    .expires_in
                    .map(|secs| check_now.saturating_add(i64::try_from(secs).unwrap_or(28_800)));

                self.store
                    .upsert_github_account(GithubAccountRecord {
                        github_id: latest.github_id,
                        github_login: latest.github_login.clone(),
                        avatar_url: latest.avatar_url.clone(),
                        scopes: parse_scope_list(refreshed.scope.as_deref(), &latest.scopes),
                        access_token_enc: new_access_enc,
                        refresh_token_enc: new_refresh_enc,
                        expires_at: new_exp,
                        updated_at: check_now,
                    })
                    .await?;

                return Ok(new_access);
            }
            return Ok(self.cipher.decrypt_str(&latest.access_token_enc)?);
        }

        Ok(self.cipher.decrypt_str(&account.access_token_enc)?)
    }

    async fn refresh_oauth_token(
        &self,
        refresh_token: &str,
    ) -> Result<OauthTokenResponse, GithubIdentityError> {
        let client_id = self
            .config
            .client_id
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| GithubIdentityError::Config("missing github.client_id".to_owned()))?;
        let client_secret = self.config.resolve_client_secret().ok_or_else(|| {
            GithubIdentityError::Config("missing github.client_secret".to_owned())
        })?;

        let url = format!(
            "{}/login/oauth/access_token",
            self.config.oauth_base_url.trim_end_matches('/')
        );
        let resp = self
            .http
            .post(&url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/json")
            .json(&json!({
                "client_id": client_id,
                "client_secret": client_secret.as_str(),
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
            }))
            .send()
            .await?;

        parse_oauth_token_response(resp).await
    }

    async fn dispatch_github_action(
        &self,
        access_token: &str,
        action: &GithubUserAction,
    ) -> Result<(u16, Value), GithubIdentityError> {
        let api_base = self.config.api_base_url.trim_end_matches('/');
        let (method, path, query, body): (Method, String, Vec<(&str, String)>, Option<Value>) =
            match action {
                GithubUserAction::GetViewer => (Method::GET, "/user".to_owned(), vec![], None),
                GithubUserAction::ListRepos {
                    page,
                    per_page,
                    visibility,
                } => {
                    let mut q = Vec::new();
                    if let Some(p) = page {
                        q.push(("page", p.to_string()));
                    }
                    if let Some(pp) = per_page {
                        q.push(("per_page", pp.to_string()));
                    }
                    if let Some(vis) = visibility {
                        q.push(("visibility", vis.clone()));
                    }
                    (Method::GET, "/user/repos".to_owned(), q, None)
                }
                GithubUserAction::GetPullRequest {
                    owner,
                    repo,
                    number,
                } => (
                    Method::GET,
                    format!("/repos/{owner}/{repo}/pulls/{number}"),
                    vec![],
                    None,
                ),
                GithubUserAction::GetIssue {
                    owner,
                    repo,
                    number,
                } => (
                    Method::GET,
                    format!("/repos/{owner}/{repo}/issues/{number}"),
                    vec![],
                    None,
                ),
                GithubUserAction::CreateIssueComment {
                    owner,
                    repo,
                    number,
                    body,
                } => (
                    Method::POST,
                    format!("/repos/{owner}/{repo}/issues/{number}/comments"),
                    vec![],
                    Some(json!({ "body": body })),
                ),
                GithubUserAction::ReplyReviewComment {
                    owner,
                    repo,
                    pull_number,
                    comment_id,
                    body,
                } => (
                    Method::POST,
                    format!(
                        "/repos/{owner}/{repo}/pulls/{pull_number}/comments/{comment_id}/replies"
                    ),
                    vec![],
                    Some(json!({ "body": body })),
                ),
                GithubUserAction::AddLabels {
                    owner,
                    repo,
                    number,
                    labels,
                } => (
                    Method::POST,
                    format!("/repos/{owner}/{repo}/issues/{number}/labels"),
                    vec![],
                    Some(json!({ "labels": labels })),
                ),
                GithubUserAction::RemoveLabel {
                    owner,
                    repo,
                    number,
                    name,
                } => (
                    Method::DELETE,
                    format!(
                        "/repos/{owner}/{repo}/issues/{number}/labels/{}",
                        percent_encode(name)
                    ),
                    vec![],
                    None,
                ),
                GithubUserAction::SubmitPrReview {
                    owner,
                    repo,
                    number,
                    event,
                    body,
                    commit_id,
                } => {
                    let mut obj = serde_json::Map::new();
                    obj.insert(
                        "event".to_owned(),
                        serde_json::to_value(event).unwrap_or(Value::String("COMMENT".to_owned())),
                    );
                    if let Some(b) = body {
                        obj.insert("body".to_owned(), Value::String(b.clone()));
                    }
                    if let Some(cid) = commit_id {
                        obj.insert("commit_id".to_owned(), Value::String(cid.clone()));
                    }
                    (
                        Method::POST,
                        format!("/repos/{owner}/{repo}/pulls/{number}/reviews"),
                        vec![],
                        Some(Value::Object(obj)),
                    )
                }
                GithubUserAction::MergePullRequest {
                    owner,
                    repo,
                    number,
                    commit_title,
                    commit_message,
                    merge_method,
                    sha,
                } => {
                    let mut obj = serde_json::Map::new();
                    if let Some(t) = commit_title {
                        obj.insert("commit_title".to_owned(), Value::String(t.clone()));
                    }
                    if let Some(m) = commit_message {
                        obj.insert("commit_message".to_owned(), Value::String(m.clone()));
                    }
                    if let Some(mm) = merge_method {
                        obj.insert(
                            "merge_method".to_owned(),
                            serde_json::to_value(mm).unwrap_or(Value::String("merge".to_owned())),
                        );
                    }
                    if let Some(s) = sha {
                        obj.insert("sha".to_owned(), Value::String(s.clone()));
                    }
                    (
                        Method::PUT,
                        format!("/repos/{owner}/{repo}/pulls/{number}/merge"),
                        vec![],
                        Some(Value::Object(obj)),
                    )
                }
                GithubUserAction::CloseIssue {
                    owner,
                    repo,
                    number,
                    state_reason,
                } => {
                    let mut obj = serde_json::Map::new();
                    obj.insert("state".to_owned(), Value::String("closed".to_owned()));
                    if let Some(reason) = state_reason {
                        obj.insert("state_reason".to_owned(), Value::String(reason.clone()));
                    }
                    (
                        Method::PATCH,
                        format!("/repos/{owner}/{repo}/issues/{number}"),
                        vec![],
                        Some(Value::Object(obj)),
                    )
                }
                GithubUserAction::ClosePullRequest {
                    owner,
                    repo,
                    number,
                } => (
                    Method::PATCH,
                    format!("/repos/{owner}/{repo}/pulls/{number}"),
                    vec![],
                    Some(json!({ "state": "closed" })),
                ),
            };

        let url = format!("{api_base}{path}");
        let mut req = self
            .http
            .request(method, &url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .bearer_auth(access_token);

        if !query.is_empty() {
            req = req.query(&query);
        }
        if let Some(payload) = body {
            req = req.json(&payload);
        }

        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        let parsed = if text.trim().is_empty() {
            Value::Null
        } else {
            serde_json::from_str(&text).unwrap_or_else(|_| json!({ "raw": text }))
        };

        if !status.is_success() {
            let msg = parsed
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("GitHub API rejected the request")
                .to_owned();
            return Err(GithubIdentityError::Upstream {
                status: status.as_u16(),
                message: msg,
            });
        }

        Ok((status.as_u16(), parsed))
    }
}

/// 生成人类可读的高危/常规 GitHub 动作摘要（用于二次确认卡片与审计日志）。
#[must_use]
pub fn format_action_summary(action: &GithubUserAction) -> String {
    match action {
        GithubUserAction::GetViewer => "查询当前 GitHub 账号信息".to_owned(),
        GithubUserAction::ListRepos { .. } => "列举可访问仓库".to_owned(),
        GithubUserAction::GetPullRequest {
            owner,
            repo,
            number,
        } => {
            format!("查看 PR {owner}/{repo}#{number}")
        }
        GithubUserAction::GetIssue {
            owner,
            repo,
            number,
        } => {
            format!("查看 Issue {owner}/{repo}#{number}")
        }
        GithubUserAction::CreateIssueComment {
            owner,
            repo,
            number,
            ..
        } => {
            format!("评论 {owner}/{repo}#{number}")
        }
        GithubUserAction::ReplyReviewComment {
            owner,
            repo,
            pull_number,
            comment_id,
            ..
        } => {
            format!("回复 Review 评论 {owner}/{repo}#{pull_number} (comment {comment_id})")
        }
        GithubUserAction::AddLabels {
            owner,
            repo,
            number,
            labels,
        } => {
            format!(
                "为 {owner}/{repo}#{number} 添加标签 [{}]",
                labels.join(", ")
            )
        }
        GithubUserAction::RemoveLabel {
            owner,
            repo,
            number,
            name,
        } => {
            format!("从 {owner}/{repo}#{number} 移除标签 `{name}`")
        }
        GithubUserAction::SubmitPrReview {
            owner,
            repo,
            number,
            event,
            ..
        } => {
            format!("对 PR {owner}/{repo}#{number} 提交 Review ({event:?})")
        }
        GithubUserAction::MergePullRequest {
            owner,
            repo,
            number,
            merge_method,
            ..
        } => {
            let method = match merge_method.unwrap_or(MergeMethod::Merge) {
                MergeMethod::Merge => "merge",
                MergeMethod::Squash => "squash",
                MergeMethod::Rebase => "rebase",
            };
            format!("合并 PR {owner}/{repo}#{number}（方式：{method}）")
        }
        GithubUserAction::CloseIssue {
            owner,
            repo,
            number,
            ..
        } => {
            format!("关闭 Issue {owner}/{repo}#{number}")
        }
        GithubUserAction::ClosePullRequest {
            owner,
            repo,
            number,
        } => {
            format!("关闭 PR {owner}/{repo}#{number}")
        }
    }
}

/// 严格校验 `installation_request` 相对路径，防止 SSRF 与目录穿越。
pub fn validate_installation_path(path: &str) -> Result<(), GithubIdentityError> {
    if !(path.starts_with("/repos/") || path.starts_with("/orgs/")) {
        return Err(GithubIdentityError::InvalidPath(
            "path must start with `/repos/` or `/orgs/`".to_owned(),
        ));
    }
    if path.contains("://")
        || path.contains(['\\', '?', '#', '@', '\0', '\r', '\n'])
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(GithubIdentityError::InvalidPath(
            "path contains forbidden scheme, delimiter, or control character".to_owned(),
        ));
    }
    if path.split('/').any(|seg| seg == ".." || seg == ".") {
        return Err(GithubIdentityError::InvalidPath(
            "path must not contain `.` or `..` traversal segments".to_owned(),
        ));
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return Err(GithubIdentityError::InvalidPath(
            "path must not contain percent-encoded traversal characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_user_action_segments(action: &GithubUserAction) -> Result<(), GithubIdentityError> {
    match action {
        GithubUserAction::GetViewer | GithubUserAction::ListRepos { .. } => Ok(()),
        GithubUserAction::GetPullRequest { owner, repo, .. }
        | GithubUserAction::GetIssue { owner, repo, .. }
        | GithubUserAction::CreateIssueComment { owner, repo, .. }
        | GithubUserAction::ReplyReviewComment { owner, repo, .. }
        | GithubUserAction::AddLabels { owner, repo, .. }
        | GithubUserAction::RemoveLabel { owner, repo, .. }
        | GithubUserAction::SubmitPrReview { owner, repo, .. }
        | GithubUserAction::MergePullRequest { owner, repo, .. }
        | GithubUserAction::CloseIssue { owner, repo, .. }
        | GithubUserAction::ClosePullRequest { owner, repo, .. } => {
            validate_segment("owner", owner)?;
            validate_segment("repo", repo)?;
            Ok(())
        }
    }
}

fn validate_segment(field: &str, val: &str) -> Result<(), GithubIdentityError> {
    if val.is_empty()
        || val == "."
        || val == ".."
        || val.contains(['/', '\\', '?', '#', '@', '\0', '\r', '\n'])
        || val.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(GithubIdentityError::InvalidPath(format!(
            "invalid `{field}` segment"
        )));
    }
    Ok(())
}
