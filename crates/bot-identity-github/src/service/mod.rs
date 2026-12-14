//! GitHub OAuth 身份绑定、群聊防抢绑 6 位短码、AEAD 令牌自动刷新与受控代理 API。
//!
//! 安全红线：
//! - 明文 OAuth `access_token` / `refresh_token` 仅在内存中以 `Zeroizing<String>` 短暂存在，
//!   落库前强制通过 [`SecretCipher`] 加密为 `enc:v1:...`，**永不返回给插件、永不写入日志**。
//! - 群聊 OAuth 回调绝不直接绑定到发起者，而是签发 6 位 CSPRNG 一次性短码（数据库仅存 SHA-256 哈希，
//!   限 5 次错误尝试），用户在 QQ 发送 `/github confirm <code>` 时绑定到**发指令者本人**。
//! - 高危写动作（`MergePullRequest` / `CloseIssue` / `ClosePullRequest`）强制要求一次性 5 分钟
//!   二次确认令牌，且严格校验 `(bot_id, actor_openid, plugin_id, action)` 完全一致。

mod actions;
mod app_token;
mod helpers;

pub use actions::{format_action_summary, validate_installation_path};
pub(crate) use helpers::{
    generate_6digit_short_code, normalize_base_url, parse_scope_list, percent_encode,
    validate_github_base_urls,
};

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use bot_core::{
    GithubAccountRecord, GithubConfig, GithubOauthStateRecord, HostStore, NewAuditLog,
    SecretCipher, ShortCodeVerifyOutcome, random_hex, sha256_hex, unix_to_rfc3339,
};
use bot_rpc_schema::{
    GithubAsUserActionResult, GithubBindingStatusResult, GithubConfirmCodeResult,
    GithubInstallationRequestResult, GithubStartBindResult, GithubUnbindResult,
};
use chrono::Utc;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::GithubIdentityError;
use crate::pages::{BindGuidePageData, BindSuccessPageData, ShortCodePageData, mask_openid};

/// 群聊短码最大错误尝试次数（防 6 位数字爆破）。
pub const SHORT_CODE_MAX_ATTEMPTS: u32 = 5;
/// OAuth token 提前刷新余量（秒）。
const TOKEN_REFRESH_MARGIN_SECS: i64 = 60;
const USER_AGENT: &str = "Hx-qqbot/0.1";
const GITHUB_API_VERSION: &str = "2022-11-28";

/// 构造群聊防抢绑短码的规范用户隔离作用域键（`user:<openid>`）。
#[must_use]
pub fn user_short_code_scope(user_openid: &str) -> String {
    format!("user:{}", user_openid.trim())
}

/// `start_bind` 返回值（同时提供宿主引导页链接与直连 GitHub OAuth 链接）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartBindOutcome {
    pub state: String,
    /// 若配置了 `public_base_url`，指向 `/oauth/github/start?state=...` 引导页；否则为直连 OAuth URL。
    pub authorize_url: String,
    /// 直连 GitHub `login/oauth/authorize` 的完整 URL。
    pub github_authorize_url: String,
    pub expires_at: String,
    pub requires_confirm_code: bool,
}

impl StartBindOutcome {
    /// 转换为 JSON-RPC 2.0 `github.start_bind` 响应结构。
    #[must_use]
    pub fn into_rpc_result(self) -> GithubStartBindResult {
        GithubStartBindResult {
            authorize_url: self.authorize_url,
            expires_at: self.expires_at,
            requires_confirm_code: self.requires_confirm_code,
        }
    }
}

/// `handle_oauth_callback` 处理结果：私聊直绑成功，群聊签发 6 位防抢绑短码。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OauthCallbackOutcome {
    Bound(BindSuccessPageData),
    ShortCode(ShortCodePageData),
}

/// `as_user_action` 执行结果：可直接成功，或对高危写操作返回二次确认要求。
#[derive(Debug, Clone, PartialEq)]
pub enum UserActionOutcome {
    /// 需要用户在 QQ 端二次确认后携带 `confirmation_token` 重新提交。
    NeedsConfirmation {
        needs_confirmation: bool,
        confirmation_token: String,
        summary: String,
        expires_at: String,
    },
    /// 动作已通过 GitHub REST API 执行完成（`actor_login` 为实际操作者账号）。
    Executed(GithubAsUserActionResult),
}

/// `installation_request` 返回结果（含 ETag 与 `304 Not Modified` 标志）。
#[derive(Debug, Clone, PartialEq)]
pub struct InstallationResponse {
    pub status: u16,
    pub data: Value,
    pub etag: Option<String>,
    pub not_modified: bool,
}

impl InstallationResponse {
    /// 转换为 JSON-RPC 2.0 `github.installation_request` 响应结构。
    #[must_use]
    pub fn into_rpc_result(self) -> GithubInstallationRequestResult {
        GithubInstallationRequestResult {
            status: self.status,
            data: self.data,
        }
    }
}

type RefreshLockMap = Arc<StdMutex<HashMap<u64, Arc<tokio::sync::Mutex<()>>>>>;

/// 内置 GitHub 身份绑定与受控代理核心服务（线程安全，可廉价 `Clone`）。
#[derive(Clone)]
pub struct GithubIdentityService {
    store: HostStore,
    cipher: SecretCipher,
    config: GithubConfig,
    public_base_url: Option<String>,
    oauth_ui_base_url: Option<String>,
    http: Client,
    refresh_locks: RefreshLockMap,
    /// GitHub App 安装令牌缓存（App JWT → installation access token）。
    app_tokens: app_token::InstallationTokenCache,
}

impl fmt::Debug for GithubIdentityService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubIdentityService")
            .field("config", &self.config)
            .field("public_base_url", &self.public_base_url)
            .field("oauth_ui_base_url", &self.oauth_ui_base_url)
            .finish()
    }
}

impl GithubIdentityService {
    /// 构造默认超时的 GitHub 身份服务（校验非本机回环禁止明文 `http://`）。
    pub fn new(
        store: HostStore,
        cipher: SecretCipher,
        config: GithubConfig,
        public_base_url: Option<String>,
    ) -> Result<Self, GithubIdentityError> {
        validate_github_base_urls(&config)?;
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(25))
            .build()?;
        Ok(Self::with_http_client(
            store,
            cipher,
            config,
            public_base_url,
            http,
        ))
    }

    /// 使用自定义 `reqwest::Client` 构造服务（便于复用连接池或测试代理）。
    #[must_use]
    pub fn with_http_client(
        store: HostStore,
        cipher: SecretCipher,
        config: GithubConfig,
        public_base_url: Option<String>,
        http: Client,
    ) -> Self {
        let normalized_base = normalize_base_url(public_base_url);
        Self {
            store,
            cipher,
            config,
            public_base_url: normalized_base,
            oauth_ui_base_url: None,
            http,
            refresh_locks: Arc::new(StdMutex::new(HashMap::new())),
            app_tokens: app_token::InstallationTokenCache::default(),
        }
    }

    /// 配置独立托管的 OAuth 前端基地址（设置后 `start_bind` 直接签发 `{ui_base}/guide?state=...&mode=...`）。
    #[must_use]
    pub fn with_oauth_ui_base_url(mut self, oauth_ui_base_url: Option<String>) -> Self {
        self.oauth_ui_base_url = normalize_base_url(oauth_ui_base_url);
        self
    }

    pub(super) fn refresh_lock_for(&self, github_id: u64) -> Arc<tokio::sync::Mutex<()>> {
        let mut map = self
            .refresh_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            map.entry(github_id)
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    /// 返回当前 GitHub 配置引用（`Debug` 已脱敏）。
    #[must_use]
    pub fn config(&self) -> &GithubConfig {
        &self.config
    }

    /// 发起 GitHub OAuth 绑定：私聊返回直绑链接，群聊标记 `is_group = true` 启用 6 位短码防抢绑。
    pub async fn start_bind(
        &self,
        bot_id: &str,
        user_openid: &str,
        is_group: bool,
        scope_id: &str,
    ) -> Result<StartBindOutcome, GithubIdentityError> {
        self.ensure_enabled()?;
        let now = Utc::now().timestamp();
        let ttl = self.config.oauth_state_ttl_secs.max(60);
        let expires_at_unix = now.saturating_add(i64::try_from(ttl).unwrap_or(300));
        let state = random_hex(24)?;

        self.store
            .create_oauth_state(GithubOauthStateRecord {
                state: state.clone(),
                bot_id: bot_id.to_owned(),
                user_openid: user_openid.to_owned(),
                scope_id: scope_id.to_owned(),
                is_group,
                expires_at: expires_at_unix,
                consumed_at: None,
            })
            .await?;

        let github_authorize_url = self.build_github_authorize_url(&state)?;
        let mode = if is_group { "short_code" } else { "direct" };
        let authorize_url = if let Some(ui_base) = &self.oauth_ui_base_url {
            format!(
                "{ui_base}/guide?state={}&mode={mode}",
                percent_encode(&state)
            )
        } else if let Some(base) = &self.public_base_url {
            format!("{base}/oauth/github/start?state={}", percent_encode(&state))
        } else {
            github_authorize_url.clone()
        };

        self.audit(
            "qq_user",
            user_openid,
            Some(bot_id),
            "github.start_bind",
            scope_id,
            "ok",
            Some(json!({ "is_group": is_group })),
        )
        .await;

        Ok(StartBindOutcome {
            state,
            authorize_url,
            github_authorize_url,
            expires_at: unix_to_rfc3339(expires_at_unix),
            requires_confirm_code: is_group,
        })
    }

    /// 构造直连 GitHub `login/oauth/authorize` URL。
    pub fn build_github_authorize_url(&self, state: &str) -> Result<String, GithubIdentityError> {
        let client_id = self
            .config
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| GithubIdentityError::Config("missing github.client_id".to_owned()))?;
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
        if let Some(base) = &self.public_base_url {
            let redirect = format!("{base}/oauth/github/callback");
            url.push_str("&redirect_uri=");
            url.push_str(&percent_encode(&redirect));
        }
        Ok(url)
    }

    /// 只读查询未消费的 OAuth `state` 并构建授权前引导页渲染数据。
    pub async fn get_bind_guide_data(
        &self,
        state: &str,
    ) -> Result<BindGuidePageData, GithubIdentityError> {
        self.ensure_enabled()?;
        let now = Utc::now().timestamp();
        let rec = self
            .store
            .peek_oauth_state(state.trim(), now)
            .await?
            .ok_or(GithubIdentityError::InvalidState)?;
        let authorize_url = self.build_github_authorize_url(&rec.state)?;
        let bot_name = self
            .config
            .bot_display_name
            .clone()
            .unwrap_or_else(|| format!("Hx-qqbot ({})", rec.bot_id));
        let ttl_secs = u64::try_from((rec.expires_at - now).max(0)).unwrap_or(0);

        Ok(BindGuidePageData {
            bot_name,
            bot_id: rec.bot_id,
            masked_openid: mask_openid(&rec.user_openid),
            is_group: rec.is_group,
            scopes: self.config.oauth_scopes.clone(),
            authorize_url,
            expires_in_secs: ttl_secs,
        })
    }

    /// 处理 GitHub OAuth 回调：一次性消费 `state` → 换取 token → 拉取 `/user` → AEAD 加密落库。
    ///
    /// - 私聊（`is_group = false`）：直接写入 `github_qq_links` 并返回绑定成功页数据。
    /// - 群聊（`is_group = true`）：**绝不直接绑定**，而是签发 6 位一次性短码（SHA-256 存库，限 5 次尝试）。
    pub async fn handle_oauth_callback(
        &self,
        code: &str,
        state: &str,
    ) -> Result<OauthCallbackOutcome, GithubIdentityError> {
        self.ensure_enabled()?;
        let code = code.trim();
        let state = state.trim();
        if code.is_empty() {
            return Err(GithubIdentityError::OauthDenied(
                "missing authorization code".to_owned(),
            ));
        }

        let now = Utc::now().timestamp();
        let state_rec = self
            .store
            .consume_oauth_state(state, now)
            .await?
            .ok_or(GithubIdentityError::InvalidState)?;

        let token_resp = self.exchange_code_for_token(code).await?;
        let access_plain = Zeroizing::new(token_resp.access_token);
        let refresh_plain = token_resp.refresh_token.map(Zeroizing::new);
        let user = self.fetch_github_viewer(access_plain.as_str()).await?;

        let access_token_enc = self.cipher.encrypt_str(access_plain.as_str())?;
        let refresh_token_enc = match &refresh_plain {
            Some(rt) if !rt.is_empty() => Some(self.cipher.encrypt_str(rt.as_str())?),
            _ => None,
        };
        drop(access_plain);
        drop(refresh_plain);

        let scopes = parse_scope_list(token_resp.scope.as_deref(), &self.config.oauth_scopes);
        let expires_at = token_resp
            .expires_in
            .map(|secs| now.saturating_add(i64::try_from(secs).unwrap_or(28_800)));

        self.store
            .upsert_github_account(GithubAccountRecord {
                github_id: user.id,
                github_login: user.login.clone(),
                avatar_url: user.avatar_url.clone(),
                scopes: scopes.clone(),
                access_token_enc,
                refresh_token_enc,
                expires_at,
                updated_at: now,
            })
            .await?;

        if !state_rec.is_group {
            self.store
                .link_github_qq(&state_rec.bot_id, &state_rec.user_openid, user.id, now)
                .await?;
            self.audit(
                "qq_user",
                &state_rec.user_openid,
                Some(&state_rec.bot_id),
                "github.bind_direct",
                &format!("github:{}", user.login),
                "ok",
                Some(json!({ "github_id": user.id })),
            )
            .await;

            return Ok(OauthCallbackOutcome::Bound(BindSuccessPageData {
                github_login: user.login,
                github_id: user.id,
                avatar_url: user.avatar_url,
                bot_id: state_rec.bot_id,
                masked_openid: mask_openid(&state_rec.user_openid),
                scopes,
                auto_close_secs: 15,
            }));
        }

        // 群聊防抢绑与防跨用户锁死 DoS：仅签发 6 位随机短码，按发起者 `user:<openid>` 严格隔离，
        // 数据库只保存 SHA-256 哈希，绝不在回调阶段直接写入 `github_qq_links`。
        let short_code = generate_6digit_short_code()?;
        let code_hash = sha256_hex(short_code.as_bytes());
        let ttl_secs = self.config.short_code_ttl_secs.max(60);
        let code_exp = now.saturating_add(i64::try_from(ttl_secs).unwrap_or(300));
        let target_scope = user_short_code_scope(&state_rec.user_openid);

        self.store
            .create_short_code(
                &code_hash,
                user.id,
                &state_rec.bot_id,
                &target_scope,
                SHORT_CODE_MAX_ATTEMPTS,
                code_exp,
            )
            .await?;

        self.audit(
            "github_user",
            &user.login,
            Some(&state_rec.bot_id),
            "github.short_code_issued",
            &target_scope,
            "ok",
            Some(json!({
                "github_id": user.id,
                "origin_scope": state_rec.scope_id,
                "max_attempts": SHORT_CODE_MAX_ATTEMPTS,
            })),
        )
        .await;

        Ok(OauthCallbackOutcome::ShortCode(ShortCodePageData {
            github_login: user.login,
            avatar_url: user.avatar_url,
            bot_id: state_rec.bot_id,
            short_code: short_code.to_string(),
            command_prefix: "/github confirm".to_owned(),
            ttl_secs,
            expires_at_unix: code_exp,
            max_attempts: SHORT_CODE_MAX_ATTEMPTS,
        }))
    }

    /// 校验 6 位一次性短码并绑定到**发起者本人**的 `(bot_id, user_openid)`。
    ///
    /// 安全护栏：
    /// - 严格校验去除空白/`-` 后为 6 位 ASCII 数字，格式非法直接拒绝且不消耗有效尝试次数。
    /// - 强制按 `user:<user_openid>` 隔离作用域，防止群内他人抢绑及跨用户/跨群乱猜 5 次锁死 DoS。
    pub async fn confirm_short_code(
        &self,
        bot_id: &str,
        user_openid: &str,
        scope_id: Option<&str>,
        raw_code: &str,
    ) -> Result<GithubConfirmCodeResult, GithubIdentityError> {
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

        let expected_scope = user_short_code_scope(user_openid);
        if let Some(explicit) = scope_id.map(str::trim).filter(|s| !s.is_empty()) {
            if explicit.starts_with("user:") && explicit != expected_scope {
                return Err(GithubIdentityError::InvalidShortCode {
                    remaining_attempts: None,
                });
            }
        }

        let candidate_hash = sha256_hex(normalized.as_bytes());
        let now = Utc::now().timestamp();

        let outcome = self
            .store
            .verify_and_consume_short_code(
                bot_id,
                Some(expected_scope.as_str()),
                user_openid,
                &candidate_hash,
                now,
            )
            .await?;

        match outcome {
            ShortCodeVerifyOutcome::Bound {
                github_id,
                github_login,
            } => {
                self.audit(
                    "qq_user",
                    user_openid,
                    Some(bot_id),
                    "github.confirm_code",
                    &format!("github:{github_login}"),
                    "ok",
                    Some(json!({ "github_id": github_id })),
                )
                .await;
                Ok(GithubConfirmCodeResult {
                    bound: true,
                    github_login,
                    github_user_id: github_id,
                })
            }
            ShortCodeVerifyOutcome::Mismatch {
                min_remaining_attempts,
            } => {
                self.audit(
                    "qq_user",
                    user_openid,
                    Some(bot_id),
                    "github.confirm_code",
                    scope_id.unwrap_or("*"),
                    "mismatch",
                    Some(json!({ "remaining_attempts": min_remaining_attempts })),
                )
                .await;
                Err(GithubIdentityError::InvalidShortCode {
                    remaining_attempts: min_remaining_attempts,
                })
            }
            ShortCodeVerifyOutcome::LockedOut => {
                self.audit(
                    "qq_user",
                    user_openid,
                    Some(bot_id),
                    "github.confirm_code",
                    scope_id.unwrap_or("*"),
                    "locked_out",
                    None,
                )
                .await;
                Err(GithubIdentityError::ShortCodeLocked)
            }
        }
    }

    /// 查询 `(bot_id, user_openid)` 绑定公开状态（绝不返回 token）。
    pub async fn binding_status(
        &self,
        bot_id: &str,
        user_openid: &str,
    ) -> Result<GithubBindingStatusResult, GithubIdentityError> {
        match self.store.get_github_binding(bot_id, user_openid).await? {
            None => Ok(GithubBindingStatusResult {
                bound: false,
                github_login: None,
                github_user_id: None,
                avatar_url: None,
                bound_at: None,
                scopes: Vec::new(),
            }),
            Some(link) => Ok(GithubBindingStatusResult {
                bound: true,
                github_login: Some(link.account.github_login),
                github_user_id: Some(link.account.github_id),
                avatar_url: link.account.avatar_url,
                bound_at: Some(unix_to_rfc3339(link.linked_at)),
                scopes: link.account.scopes,
            }),
        }
    }

    /// 解除 `(bot_id, user_openid)` 的 GitHub 绑定。
    pub async fn unbind(
        &self,
        bot_id: &str,
        user_openid: &str,
    ) -> Result<GithubUnbindResult, GithubIdentityError> {
        let unbound = self.store.unlink_github_qq(bot_id, user_openid).await?;
        self.audit(
            "qq_user",
            user_openid,
            Some(bot_id),
            "github.unbind",
            user_openid,
            if unbound { "ok" } else { "noop" },
            None,
        )
        .await;
        Ok(GithubUnbindResult { unbound })
    }

    fn ensure_enabled(&self) -> Result<(), GithubIdentityError> {
        if !self.config.enabled {
            return Err(GithubIdentityError::Disabled);
        }
        validate_github_base_urls(&self.config)?;
        Ok(())
    }

    async fn exchange_code_for_token(
        &self,
        code: &str,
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
                "code": code,
            }))
            .send()
            .await?;

        parse_oauth_token_response(resp).await
    }

    async fn fetch_github_viewer(
        &self,
        access_token: &str,
    ) -> Result<GithubUserProfile, GithubIdentityError> {
        let url = format!("{}/user", self.config.api_base_url.trim_end_matches('/'));
        let resp = self
            .http
            .get(&url)
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .bearer_auth(access_token)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            return Err(GithubIdentityError::Upstream {
                status: status.as_u16(),
                message: "failed to fetch authenticated GitHub viewer profile".to_owned(),
            });
        }
        resp.json::<GithubUserProfile>()
            .await
            .map_err(|err| GithubIdentityError::Upstream {
                status: status.as_u16(),
                message: format!("invalid GitHub /user JSON: {err}"),
            })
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
            tracing::warn!(error = %err, action, "failed to record GitHub audit log");
        }
    }
}

#[derive(Deserialize)]
struct OauthTokenRaw {
    access_token: Option<String>,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
    scope: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

pub(crate) struct OauthTokenResponse {
    pub(crate) access_token: String,
    pub(crate) refresh_token: Option<String>,
    pub(crate) expires_in: Option<u64>,
    pub(crate) scope: Option<String>,
}

#[derive(Deserialize)]
struct GithubUserProfile {
    id: u64,
    login: String,
    avatar_url: Option<String>,
}

pub(crate) async fn parse_oauth_token_response(
    resp: reqwest::Response,
) -> Result<OauthTokenResponse, GithubIdentityError> {
    let status = resp.status();
    if !status.is_success() {
        return Err(GithubIdentityError::Upstream {
            status: status.as_u16(),
            message: "GitHub OAuth token endpoint returned non-success status".to_owned(),
        });
    }
    let raw: OauthTokenRaw = resp
        .json()
        .await
        .map_err(|_| GithubIdentityError::Upstream {
            status: status.as_u16(),
            message: "failed to decode GitHub OAuth token response".to_owned(),
        })?;

    if let Some(err_code) = raw.error {
        let desc = raw.error_description.unwrap_or_else(|| err_code.clone());
        return Err(GithubIdentityError::OauthDenied(format!(
            "{err_code}: {desc}"
        )));
    }
    let access_token = raw
        .access_token
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| GithubIdentityError::Upstream {
            status: status.as_u16(),
            message: "GitHub OAuth response missing access_token".to_owned(),
        })?;
    Ok(OauthTokenResponse {
        access_token,
        refresh_token: raw.refresh_token,
        expires_in: raw.expires_in,
        scope: raw.scope,
    })
}
