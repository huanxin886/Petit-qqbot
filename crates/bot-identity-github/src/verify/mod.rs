//! 独立「只读 GitHub 身份与活跃度校验」核心服务（与主读写 GitHub App 彻底隔离）。
//!
//! 安全与隐私不变量：
//! - **Token 零落盘**：OAuth 换取的 `Zeroizing<String>` `access_token` 仅在回调内存短暂使用，
//!   校验查询结束后立即 `drop` 清零，**绝不写入 SQLite、绝不返回给插件、绝不打印日志**。
//! - **HTTP 安全**：`reqwest::Client` 强制 `redirect::Policy::none()` 防跳转泄露 token，
//!   同时默认继承环境 `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY`。
//! - **防注入与防抢绑**：严格校验 `login`（`^[A-Za-z0-9-]{1,39}$`）与 `owner/repo`；
//!   群聊/频道通过后签发 6 位 CSPRNG ASCII 数字短码（仅存 SHA-256 哈希，按 `user:<openid>` 隔离，
//!   限 5 次尝试）；未通过校验绝不签发短码。

mod client;

pub use client::{extract_repo_slug_from_url, validate_github_login};

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use bot_core::{
    GithubVerifyConfig, GithubVerifyStateRow, HostStore, NewAuditLog, VerifyCodeConfirmOutcome,
    normalize_github_repo, random_hex, sha256_hex, validate_https_or_loopback_url,
};
use bot_rpc_schema::{
    GithubVerifyRecord, GithubVerifyRepoMutateResult, GithubVerifyReposListResult,
    GithubVerifyStartResult, GithubVerifyStatusResult,
};
use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use reqwest::Client;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::GithubIdentityError;
use crate::pages::{VerifyGuidePageData, VerifyResultPageData, mask_openid};
use crate::service::{
    SHORT_CODE_MAX_ATTEMPTS, generate_6digit_short_code, normalize_base_url, percent_encode,
    user_short_code_scope,
};

/// 新成员入群自动守卫的 `scope_id` 前缀（强制免 6 位确认短码，授权通过即直接落库并触发自动解禁）。
pub const JOIN_GATE_SCOPE_PREFIX: &str = "join_gate:";

/// 只读校验 OAuth 回调结果（含渲染页数据与结构化记录）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyCallbackOutcome {
    pub record: GithubVerifyRecord,
    pub page: VerifyResultPageData,
    /// 仅当启用确认短码模式、处于群聊/频道且 `record.passed == true` 时生成 6 位一次性短码。
    pub short_code: Option<String>,
    /// 本次消费的 OAuth `state`（供宿主入群守卫精确匹配挂起记录）。
    pub verify_state: String,
    /// 发起校验时携带的作用域标识（入群守卫为 `join_gate:<group_openid>`）。
    pub scope_id: Option<String>,
}

/// 面向外部用户的只读 GitHub 身份与活跃度校验服务（线程安全，可廉价 `Clone`）。
#[derive(Clone)]
pub struct GithubVerifyService {
    store: HostStore,
    config: GithubVerifyConfig,
    public_base_url: Option<String>,
    oauth_ui_base_url: Option<String>,
    http: Client,
}

impl fmt::Debug for GithubVerifyService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubVerifyService")
            .field("config", &self.config)
            .field("public_base_url", &self.public_base_url)
            .field("oauth_ui_base_url", &self.oauth_ui_base_url)
            .finish()
    }
}

impl GithubVerifyService {
    /// 构造默认超时的只读校验服务（禁止 HTTP 重定向，默认继承 `HTTPS_PROXY`/`NO_PROXY`）。
    pub fn new(
        store: HostStore,
        config: GithubVerifyConfig,
        public_base_url: Option<String>,
    ) -> Result<Self, GithubIdentityError> {
        validate_verify_base_urls(&config)?;
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(25))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self::with_http_client(store, config, public_base_url, http))
    }

    /// 使用自定义 `reqwest::Client` 构造服务（便于测试注入）。
    #[must_use]
    pub fn with_http_client(
        store: HostStore,
        config: GithubVerifyConfig,
        public_base_url: Option<String>,
        http: Client,
    ) -> Self {
        let normalized_base = normalize_base_url(public_base_url);
        Self {
            store,
            config,
            public_base_url: normalized_base,
            oauth_ui_base_url: None,
            http,
        }
    }

    /// 配置独立托管的 OAuth 前端基地址（设置后 `start_verify` 直接签发 `{ui_base}/verify-guide?state=...&mode=...`）。
    #[must_use]
    pub fn with_oauth_ui_base_url(mut self, oauth_ui_base_url: Option<String>) -> Self {
        self.oauth_ui_base_url = normalize_base_url(oauth_ui_base_url);
        self
    }

    /// 是否已启用独立只读校验通道。
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    /// 返回脱敏配置引用。
    #[must_use]
    pub const fn config(&self) -> &GithubVerifyConfig {
        &self.config
    }

    /// 列出静态、动态及合并生效（受 `max_checked_repos` 截断）的绑定校验仓库。
    pub async fn list_repos(&self) -> Result<GithubVerifyReposListResult, GithubIdentityError> {
        let static_repos = self.config.normalized_target_repos();
        let dynamic_repos: Vec<String> = self
            .store
            .list_github_verify_repos()
            .await?
            .into_iter()
            .map(|e| e.repo)
            .collect();
        let effective_repos = self.merge_repos(&static_repos, &dynamic_repos, &[])?;
        Ok(GithubVerifyReposListResult {
            static_repos,
            dynamic_repos,
            effective_repos,
        })
    }

    /// 添加动态绑定校验仓库并记录审计日志（默认 `source = "manual"`）。
    pub async fn add_repo(
        &self,
        raw_repo: &str,
        source: Option<&str>,
        added_by: Option<&str>,
    ) -> Result<GithubVerifyRepoMutateResult, GithubIdentityError> {
        let repo = normalize_github_repo(raw_repo)?;
        let src = source
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("manual");
        let now_str = format_utc_rfc3339(Utc::now());
        let changed = self
            .store
            .add_github_verify_repo(&repo, src, added_by, &now_str)
            .await?;
        let list = self.list_repos().await?;
        self.audit(
            "verify_repo",
            added_by.unwrap_or("system"),
            None,
            "github_verify.repo_add",
            &repo,
            if changed { "ok" } else { "noop" },
            Some(json!({ "source": src })),
        )
        .await;
        Ok(GithubVerifyRepoMutateResult {
            changed,
            effective_repos: list.effective_repos,
        })
    }

    /// 移除动态绑定校验仓库（`source = Some("subscription")` 时绝不误删 `manual` 记录）。
    pub async fn remove_repo(
        &self,
        raw_repo: &str,
        source: Option<&str>,
        actor: Option<&str>,
    ) -> Result<GithubVerifyRepoMutateResult, GithubIdentityError> {
        let repo = normalize_github_repo(raw_repo)?;
        let changed = self.store.remove_github_verify_repo(&repo, source).await?;
        let list = self.list_repos().await?;
        self.audit(
            "verify_repo",
            actor.unwrap_or("system"),
            None,
            "github_verify.repo_remove",
            &repo,
            if changed { "ok" } else { "noop" },
            Some(json!({ "source": source })),
        )
        .await;
        Ok(GithubVerifyRepoMutateResult {
            changed,
            effective_repos: list.effective_repos,
        })
    }

    /// 发起只读身份与活跃度校验 OAuth 会话（是否要求 6 位短码由 `is_group && config.require_confirm_code` 决定）。
    pub async fn start_verify(
        &self,
        bot_id: &str,
        qq_openid: &str,
        is_group: bool,
        scope_id: Option<&str>,
        extra_repos: &[String],
    ) -> Result<GithubVerifyStartResult, GithubIdentityError> {
        let (res, _state) = self
            .start_verify_with_options(
                bot_id,
                qq_openid,
                is_group,
                scope_id,
                extra_repos,
                None,
                false,
            )
            .await?;
        Ok(res)
    }

    /// 发起只读身份与活跃度校验 OAuth 会话（支持自定义 TTL 与强制免短码，同时返回 `state` 供入群守卫持久化）。
    #[allow(clippy::too_many_arguments)]
    pub async fn start_verify_with_options(
        &self,
        bot_id: &str,
        qq_openid: &str,
        is_group: bool,
        scope_id: Option<&str>,
        extra_repos: &[String],
        ttl_override_secs: Option<u64>,
        force_no_short_code: bool,
    ) -> Result<(GithubVerifyStartResult, String), GithubIdentityError> {
        self.ensure_enabled()?;
        let static_repos = self.config.normalized_target_repos();
        let dynamic_repos = if self.config.include_dynamic_repos {
            self.store
                .list_github_verify_repos()
                .await?
                .into_iter()
                .map(|e| e.repo)
                .collect()
        } else {
            Vec::new()
        };
        let target_repos = self.merge_repos(&static_repos, &dynamic_repos, extra_repos)?;

        let now = Utc::now();
        let ttl = ttl_override_secs
            .unwrap_or(self.config.oauth_state_ttl_secs)
            .max(60);
        let expires_dt = now + ChronoDuration::seconds(i64::try_from(ttl).unwrap_or(300));
        let expires_at = format_utc_rfc3339(expires_dt);
        let state = random_hex(24)?;

        let is_join_gate = scope_id.is_some_and(|s| s.starts_with(JOIN_GATE_SCOPE_PREFIX));
        let require_short_code =
            is_group && self.config.require_confirm_code && !force_no_short_code && !is_join_gate;

        self.store
            .create_github_verify_state(GithubVerifyStateRow {
                state: state.clone(),
                bot_id: bot_id.to_owned(),
                qq_openid: qq_openid.to_owned(),
                scope_id: scope_id.map(ToOwned::to_owned),
                is_group,
                target_repos: target_repos.clone(),
                expires_at: expires_at.clone(),
                consumed_at: None,
            })
            .await?;

        let github_authorize_url = self.build_github_authorize_url(&state)?;
        let mode = if require_short_code {
            "short_code"
        } else {
            "direct"
        };
        let authorize_url = if let Some(ui_base) = &self.oauth_ui_base_url {
            format!(
                "{ui_base}/verify-guide?state={}&mode={mode}",
                percent_encode(&state)
            )
        } else if let Some(base) = &self.public_base_url {
            format!(
                "{base}/oauth/github-verify/start?state={}",
                percent_encode(&state)
            )
        } else {
            github_authorize_url
        };

        self.audit(
            "qq_user",
            qq_openid,
            Some(bot_id),
            "github_verify.start",
            scope_id.unwrap_or("direct"),
            "ok",
            Some(json!({
                "is_group": is_group,
                "require_short_code": require_short_code,
                "repos": target_repos.len(),
            })),
        )
        .await;

        Ok((
            GithubVerifyStartResult {
                mode: mode.to_owned(),
                authorize_url,
                expires_at,
                require_short_code,
                target_repos_count: target_repos.len(),
            },
            state,
        ))
    }

    /// 构造直连 GitHub 只读校验 `login/oauth/authorize` URL。
    pub fn build_github_authorize_url(&self, state: &str) -> Result<String, GithubIdentityError> {
        let client_id = self
            .config
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                GithubIdentityError::Config("missing github_verify.client_id".to_owned())
            })?;
        let oauth_base = self.config.oauth_base_url.trim_end_matches('/');
        let scope = self.config.oauth_scopes.join(" ");

        let mut url = format!(
            "{oauth_base}/login/oauth/authorize?client_id={}&state={}",
            percent_encode(client_id),
            percent_encode(state),
        );
        if !scope.trim().is_empty() {
            url.push_str("&scope=");
            url.push_str(&percent_encode(&scope));
        }
        if let Some(redirect) = self.callback_redirect_uri() {
            url.push_str("&redirect_uri=");
            url.push_str(&percent_encode(&redirect));
        }
        Ok(url)
    }

    /// 只读查看未消费 `state` 并构建磨砂玻璃引导页数据。
    pub async fn get_verify_guide_data(
        &self,
        state: &str,
    ) -> Result<VerifyGuidePageData, GithubIdentityError> {
        self.ensure_enabled()?;
        let now = Utc::now();
        let now_str = format_utc_rfc3339(now);
        let rec = self
            .store
            .peek_github_verify_state(state.trim(), &now_str)
            .await?
            .ok_or(GithubIdentityError::InvalidState)?;
        let authorize_url = self.build_github_authorize_url(&rec.state)?;
        let expires_in_secs = DateTime::parse_from_rfc3339(&rec.expires_at)
            .ok()
            .map(|dt| {
                dt.with_timezone(&Utc)
                    .signed_duration_since(now)
                    .num_seconds()
            })
            .map_or(self.config.oauth_state_ttl_secs, |s| {
                u64::try_from(s.max(0)).unwrap_or(0)
            });

        let is_join_gate = rec
            .scope_id
            .as_deref()
            .is_some_and(|s| s.starts_with(JOIN_GATE_SCOPE_PREFIX));
        let require_short_code = rec.is_group && self.config.require_confirm_code && !is_join_gate;

        Ok(VerifyGuidePageData {
            bot_name: self.config.bot_display_name.clone(),
            bot_id: rec.bot_id,
            masked_openid: mask_openid(&rec.qq_openid),
            is_group: require_short_code,
            scopes: self.config.oauth_scopes.clone(),
            public_repos_min: self.config.public_repos_min,
            recent_days: self.config.recent_days,
            recent_activity_min: self.config.recent_activity_min,
            target_repos: rec.target_repos,
            authorize_url,
            expires_in_secs,
        })
    }

    /// 无 `state` 访问 `/oauth/github-verify/guide` 时的静态规则说明页数据。
    pub async fn preview_guide_data(
        &self,
        default_bot_id: &str,
    ) -> Result<VerifyGuidePageData, GithubIdentityError> {
        let repos = self.list_repos().await?.effective_repos;
        Ok(VerifyGuidePageData {
            bot_name: self.config.bot_display_name.clone(),
            bot_id: default_bot_id.to_owned(),
            masked_openid: "在 QQ 发送 /gh verify".to_owned(),
            is_group: true,
            scopes: self.config.oauth_scopes.clone(),
            public_repos_min: self.config.public_repos_min,
            recent_days: self.config.recent_days,
            recent_activity_min: self.config.recent_activity_min,
            target_repos: repos,
            authorize_url: "#".to_owned(),
            expires_in_secs: self.config.oauth_state_ttl_secs,
        })
    }

    /// 处理只读校验 OAuth 回调：消费 `state` → 内存换 token → 执行路径 A/B 核验 → 立即销毁 token。
    pub async fn handle_verify_callback(
        &self,
        code: &str,
        state: &str,
    ) -> Result<VerifyCallbackOutcome, GithubIdentityError> {
        self.ensure_enabled()?;
        let code = code.trim();
        let state = state.trim();
        if code.is_empty() {
            return Err(GithubIdentityError::OauthDenied(
                "missing authorization code".to_owned(),
            ));
        }

        let now = Utc::now();
        let now_str = format_utc_rfc3339(now);
        let state_rec = self
            .store
            .consume_github_verify_state(state, &now_str)
            .await?
            .ok_or(GithubIdentityError::InvalidState)?;

        // 令牌仅驻留于 Zeroizing 栈变量，完成只读核验后即刻 drop 清零，绝不落库。
        let token_resp = self.exchange_code_for_token(code).await?;
        let access_token = Zeroizing::new(token_resp.access_token);
        drop(token_resp.refresh_token.map(Zeroizing::new));

        let viewer = self.fetch_viewer(access_token.as_str()).await?;
        validate_github_login(&viewer.login)?;

        // 路径 A：近 `recent_days` 天公开 PR 与公开 Issue 创建次数。
        let since_dt = now - ChronoDuration::days(i64::from(self.config.recent_days.max(1)));
        let since_str = format_utc_rfc3339(since_dt);
        let pr_q = format!(
            "author:{} is:public type:pr created:>={since_str}",
            viewer.login
        );
        let issue_q = format!(
            "author:{} is:public type:issue created:>={since_str}",
            viewer.login
        );
        let recent_pr_count = self
            .search_issue_total(access_token.as_str(), &pr_q)
            .await?;
        let recent_issue_count = self
            .search_issue_total(access_token.as_str(), &issue_q)
            .await?;

        // 路径 B：绑定仓库列表 Star + 批量（10 仓/批）PR/Issue 归并核验。
        let checked_repos: Vec<String> = state_rec
            .target_repos
            .into_iter()
            .take(self.config.max_checked_repos.max(1))
            .collect();
        let matched_repos = self
            .evaluate_bound_repos(access_token.as_str(), &viewer.login, &checked_repos)
            .await?;

        // 显式提前销毁明文只读令牌。
        drop(access_token);

        let (path_a_passed, path_b_passed, passed, pass_reason) =
            GithubVerifyRecord::evaluate_paths(
                viewer.public_repos,
                recent_pr_count,
                recent_issue_count,
                &matched_repos,
                self.config.public_repos_min,
                self.config.recent_activity_min,
            );

        let record = GithubVerifyRecord {
            bot_id: state_rec.bot_id.clone(),
            qq_openid: state_rec.qq_openid.clone(),
            github_id: viewer.id,
            github_login: viewer.login,
            avatar_url: viewer.avatar_url,
            public_repos: viewer.public_repos,
            recent_days: self.config.recent_days,
            recent_pr_count,
            recent_issue_count,
            path_a_passed,
            path_b_passed,
            passed,
            pass_reason,
            checked_repos,
            matched_repos,
            verified_at: now_str,
        };

        let mut issued_code: Option<String> = None;
        let mut ttl_secs: Option<u64> = None;
        let mut expires_at_unix: Option<i64> = None;

        let is_join_gate = state_rec
            .scope_id
            .as_deref()
            .is_some_and(|s| s.starts_with(JOIN_GATE_SCOPE_PREFIX));
        let need_short_code =
            state_rec.is_group && self.config.require_confirm_code && !is_join_gate;

        if !need_short_code && (!state_rec.is_group || record.passed) {
            // 私聊 C2C 或免确认码直通模式（含新成员入群守卫）：直接落库校验结果（无 token）。
            self.store
                .upsert_github_verify_record(record.clone())
                .await?;
            self.audit(
                "qq_user",
                &record.qq_openid,
                Some(&record.bot_id),
                "github_verify.direct",
                &format!("github:{}", record.github_login),
                if record.passed { "passed" } else { "failed" },
                Some(json!({
                    "github_id": record.github_id,
                    "pass_reason": record.pass_reason,
                    "join_gate": is_join_gate,
                })),
            )
            .await;
        } else if need_short_code && record.passed {
            // 群聊/频道短码确认模式通过：签发 6 位 CSPRNG 短码（仅存 SHA-256 哈希，按 `user:<openid>` 隔离）。
            let code_plain = generate_6digit_short_code()?;
            let code_hash = sha256_hex(code_plain.as_bytes());
            let code_ttl = self.config.short_code_ttl_secs.max(60);
            let exp_dt = now + ChronoDuration::seconds(i64::try_from(code_ttl).unwrap_or(300));
            let exp_str = format_utc_rfc3339(exp_dt);
            let target_scope = user_short_code_scope(&state_rec.qq_openid);

            self.store
                .create_github_verify_code(
                    &code_hash,
                    &state_rec.bot_id,
                    &target_scope,
                    &record,
                    SHORT_CODE_MAX_ATTEMPTS,
                    &exp_str,
                )
                .await?;

            self.audit(
                "github_user",
                &record.github_login,
                Some(&record.bot_id),
                "github_verify.code_issued",
                &target_scope,
                "passed",
                Some(json!({
                    "github_id": record.github_id,
                    "pass_reason": record.pass_reason,
                })),
            )
            .await;

            issued_code = Some(code_plain.to_string());
            ttl_secs = Some(code_ttl);
            expires_at_unix = Some(exp_dt.timestamp());
        } else {
            // 群聊/频道/入群守卫未通过：绝不签发短码或覆盖通过状态，仅记录审计日志并在页面展示未达标明细。
            self.audit(
                "github_user",
                &record.github_login,
                Some(&record.bot_id),
                "github_verify.rejected",
                &user_short_code_scope(&state_rec.qq_openid),
                "failed",
                Some(json!({
                    "github_id": record.github_id,
                    "public_repos": record.public_repos,
                    "recent_pr_count": record.recent_pr_count,
                    "recent_issue_count": record.recent_issue_count,
                    "join_gate": is_join_gate,
                })),
            )
            .await;
        }

        let page = VerifyResultPageData {
            bot_name: self.config.bot_display_name.clone(),
            masked_openid: mask_openid(&state_rec.qq_openid),
            is_group: need_short_code,
            public_repos_min: self.config.public_repos_min,
            recent_activity_min: self.config.recent_activity_min,
            record: record.clone(),
            short_code: issued_code.clone(),
            command_prefix: "/gh verify-confirm".to_owned(),
            short_code_ttl_secs: ttl_secs.unwrap_or(self.config.short_code_ttl_secs),
            short_code_expires_at_unix: expires_at_unix,
            max_attempts: SHORT_CODE_MAX_ATTEMPTS,
        };

        Ok(VerifyCallbackOutcome {
            record,
            page,
            short_code: issued_code,
            verify_state: state_rec.state,
            scope_id: state_rec.scope_id,
        })
    }

    /// 校验 6 位一次性短码并按 `user:<qq_openid>` 隔离原子落库，直接返回 [`GithubVerifyRecord`]。
    pub async fn confirm_verify_code(
        &self,
        bot_id: &str,
        qq_openid: &str,
        raw_code: &str,
    ) -> Result<GithubVerifyRecord, GithubIdentityError> {
        self.ensure_enabled()?;
        let normalized: String = raw_code
            .chars()
            .filter(|c| !c.is_whitespace() && *c != '-')
            .collect();
        if normalized.len() != 6 || !normalized.bytes().all(|b| b.is_ascii_digit()) {
            return Err(GithubIdentityError::InvalidShortCode {
                remaining_attempts: None,
            });
        }

        let target_scope = user_short_code_scope(qq_openid);
        let candidate_hash = sha256_hex(normalized.as_bytes());
        let now_str = format_utc_rfc3339(Utc::now());

        let outcome = self
            .store
            .verify_and_consume_github_verify_code(
                bot_id,
                &target_scope,
                qq_openid,
                &candidate_hash,
                &now_str,
            )
            .await?;

        match outcome {
            VerifyCodeConfirmOutcome::Confirmed(record) => {
                self.audit(
                    "qq_user",
                    qq_openid,
                    Some(bot_id),
                    "github_verify.confirm",
                    &format!("github:{}", record.github_login),
                    "ok",
                    Some(json!({
                        "github_id": record.github_id,
                        "pass_reason": record.pass_reason,
                    })),
                )
                .await;
                Ok(*record)
            }
            VerifyCodeConfirmOutcome::Mismatch {
                min_remaining_attempts,
            } => {
                self.audit(
                    "qq_user",
                    qq_openid,
                    Some(bot_id),
                    "github_verify.confirm",
                    &target_scope,
                    "mismatch",
                    Some(json!({ "remaining_attempts": min_remaining_attempts })),
                )
                .await;
                Err(GithubIdentityError::InvalidShortCode {
                    remaining_attempts: min_remaining_attempts,
                })
            }
            VerifyCodeConfirmOutcome::LockedOut => {
                self.audit(
                    "qq_user",
                    qq_openid,
                    Some(bot_id),
                    "github_verify.confirm",
                    &target_scope,
                    "locked_out",
                    None,
                )
                .await;
                Err(GithubIdentityError::ShortCodeLocked)
            }
        }
    }

    /// 查询 `(bot_id, qq_openid)` 的最新只读校验状态。
    pub async fn verify_status(
        &self,
        bot_id: &str,
        qq_openid: &str,
    ) -> Result<GithubVerifyStatusResult, GithubIdentityError> {
        let record = self
            .store
            .get_github_verify_record(bot_id, qq_openid)
            .await?;
        Ok(GithubVerifyStatusResult {
            verified: record.as_ref().is_some_and(|r| r.passed),
            record,
        })
    }

    /// 列出最近只读校验记录（供 Admin API 使用）。
    pub async fn list_records(
        &self,
        limit: u32,
    ) -> Result<Vec<GithubVerifyRecord>, GithubIdentityError> {
        Ok(self.store.list_github_verify_records(limit).await?)
    }

    fn ensure_enabled(&self) -> Result<(), GithubIdentityError> {
        if !self.config.enabled {
            return Err(GithubIdentityError::Disabled);
        }
        validate_verify_base_urls(&self.config)?;
        Ok(())
    }

    fn callback_redirect_uri(&self) -> Option<String> {
        self.public_base_url
            .as_deref()
            .map(|base| format!("{base}/oauth/github-verify/callback"))
    }

    fn merge_repos(
        &self,
        static_repos: &[String],
        dynamic_repos: &[String],
        extra_repos: &[String],
    ) -> Result<Vec<String>, GithubIdentityError> {
        let cap = self.config.max_checked_repos.max(1);
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for raw in static_repos
            .iter()
            .chain(dynamic_repos.iter())
            .chain(extra_repos.iter())
        {
            let norm = normalize_github_repo(raw)?;
            if seen.insert(norm.clone()) {
                out.push(norm);
                if out.len() >= cap {
                    break;
                }
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    async fn audit(
        &self,
        actor_kind: &str,
        actor_id: &str,
        bot_id: Option<&str>,
        action: &str,
        target: &str,
        result: &str,
        detail: Option<Value>,
    ) {
        let entry = NewAuditLog {
            ts: Utc::now().timestamp(),
            actor_kind: actor_kind.to_owned(),
            actor_id: actor_id.to_owned(),
            bot_id: bot_id.map(ToOwned::to_owned),
            action: action.to_owned(),
            target: target.to_owned(),
            result: result.to_owned(),
            detail_json: detail.and_then(|v| serde_json::to_string(&v).ok()),
        };
        if let Err(err) = self.store.insert_audit_log(entry).await {
            tracing::warn!(error = %err, action, "failed to record github_verify audit log");
        }
    }
}

fn validate_verify_base_urls(config: &GithubVerifyConfig) -> Result<(), GithubIdentityError> {
    validate_https_or_loopback_url("github_verify.api_base_url", &config.api_base_url)
        .map_err(|e| GithubIdentityError::Config(e.to_string()))?;
    validate_https_or_loopback_url("github_verify.oauth_base_url", &config.oauth_base_url)
        .map_err(|e| GithubIdentityError::Config(e.to_string()))?;
    Ok(())
}

fn format_utc_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}
