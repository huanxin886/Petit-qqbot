//! QQ 官方 `AccessToken` Singleflight 缓存与自动续期管理器。
//!
//! 关键约束：
//! - 响应字段 `expires_in` 同时兼容整数 `7200` 与字符串 `"7200"`。
//! - 处理 HTTP 200 但响应体包含非零 `code` + `message` 的腾讯错误格式。
//! - 并发过期通过 `tokio::sync::Mutex` + double-check 合并为单次刷新，避免惊群打爆鉴权接口。
//! - `Debug` / `Display` 严格脱敏，绝不输出 `client_secret` 或 `access_token`。

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use reqwest::Client;
use serde::{Deserialize, Deserializer, Serialize};
use tokio::sync::{Mutex, RwLock};
use tracing::debug;
use zeroize::Zeroizing;

use crate::client::HEADER_TRACE_ID;
use crate::error::QqApiError;

/// QQ 官方默认 AccessToken 端点。
pub const DEFAULT_TOKEN_URL: &str = "https://bots.qq.com/app/getAppAccessToken";
/// QQ 官方备用 AccessToken 端点。
pub const ALT_TOKEN_URL: &str = "https://api.bot.qq.com/app/getAppAccessToken";
/// 默认提前续期窗口（秒）：剩余不足 90s 时主动刷新。
pub const DEFAULT_REFRESH_MARGIN_SECS: u64 = 90;

/// `AccessToken` 缓存健康状态（只读，绝不暴露明文令牌）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenStatus {
    /// 当前缓存中是否存在未过期的有效令牌。
    pub cached: bool,
    /// 距离绝对过期的剩余秒数（未缓存或已过期时为 `None`）。
    pub expires_in_secs: Option<u64>,
}

/// [`TokenManager`] 初始化配置。
#[derive(Clone)]
pub struct TokenManagerConfig {
    pub app_id: String,
    pub client_secret: Zeroizing<String>,
    pub token_url: String,
    pub refresh_margin: Duration,
}

impl TokenManagerConfig {
    #[must_use]
    pub fn new(app_id: impl Into<String>, client_secret: impl Into<String>) -> Self {
        Self {
            app_id: app_id.into(),
            client_secret: Zeroizing::new(client_secret.into()),
            token_url: DEFAULT_TOKEN_URL.to_owned(),
            refresh_margin: Duration::from_secs(DEFAULT_REFRESH_MARGIN_SECS),
        }
    }

    #[must_use]
    pub fn token_url(mut self, url: impl Into<String>) -> Self {
        self.token_url = url.into();
        self
    }

    #[must_use]
    pub const fn refresh_margin(mut self, margin: Duration) -> Self {
        self.refresh_margin = margin;
        self
    }
}

impl fmt::Debug for TokenManagerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenManagerConfig")
            .field("app_id", &self.app_id)
            .field("client_secret", &"[REDACTED]")
            .field("token_url", &self.token_url)
            .field("refresh_margin", &self.refresh_margin)
            .finish()
    }
}

struct CachedToken {
    access_token: Zeroizing<String>,
    /// 单调递增代际号，用于 401 重试时防止迟到的旧请求误清刚刷新的新 token。
    generation: u64,
    /// 绝对过期时刻；`is_fresh` 会扣除 `refresh_margin`。
    expires_at: Instant,
}

impl CachedToken {
    fn is_fresh(&self, now: Instant, margin: Duration) -> bool {
        self.expires_at.saturating_duration_since(now) > margin
    }
}

impl fmt::Debug for CachedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedToken")
            .field("access_token", &"[REDACTED]")
            .field("generation", &self.generation)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

struct TokenManagerInner {
    http: Client,
    config: TokenManagerConfig,
    cache: RwLock<Option<CachedToken>>,
    refresh_lock: Mutex<()>,
    next_generation: AtomicU64,
}

/// 线程安全、可廉价 `Clone` 的 Singleflight `AccessToken` 管理器。
#[derive(Clone)]
pub struct TokenManager {
    inner: Arc<TokenManagerInner>,
}

impl TokenManager {
    /// 使用外部复用的 `reqwest::Client` 构建管理器。
    pub fn new(http: Client, config: TokenManagerConfig) -> Result<Self, QqApiError> {
        if config.app_id.trim().is_empty() {
            return Err(QqApiError::InvalidConfig(
                "app_id must not be empty".to_owned(),
            ));
        }
        if config.client_secret.trim().is_empty() {
            return Err(QqApiError::InvalidConfig(
                "client_secret must not be empty".to_owned(),
            ));
        }
        if config.token_url.trim().is_empty() {
            return Err(QqApiError::InvalidConfig(
                "token_url must not be empty".to_owned(),
            ));
        }
        Ok(Self {
            inner: Arc::new(TokenManagerInner {
                http,
                config,
                cache: RwLock::new(None),
                refresh_lock: Mutex::new(()),
                next_generation: AtomicU64::new(1),
            }),
        })
    }

    /// 返回关联的 `app_id`。
    #[must_use]
    pub fn app_id(&self) -> &str {
        &self.inner.config.app_id
    }

    /// 只读查询当前 `AccessToken` 缓存健康状态与剩余有效秒数（绝不暴露明文令牌）。
    #[must_use]
    pub fn status(&self) -> TokenStatus {
        let Ok(guard) = self.inner.cache.try_read() else {
            return TokenStatus {
                cached: false,
                expires_in_secs: None,
            };
        };
        let now = Instant::now();
        match guard.as_ref() {
            Some(c) if c.expires_at > now => TokenStatus {
                cached: true,
                expires_in_secs: Some(c.expires_at.saturating_duration_since(now).as_secs()),
            },
            _ => TokenStatus {
                cached: false,
                expires_in_secs: None,
            },
        }
    }

    /// 获取当前有效的 `access_token`；若不存在或进入续期窗口则通过 singleflight 刷新。
    pub async fn get_token(&self) -> Result<String, QqApiError> {
        let (token, _) = self.get_token_with_generation().await?;
        Ok(token)
    }

    /// 获取当前有效的 `(access_token, generation)`，配合 [`Self::invalidate_if_generation`] 使用。
    pub async fn get_token_with_generation(&self) -> Result<(String, u64), QqApiError> {
        let now = Instant::now();
        let margin = self.inner.config.refresh_margin;

        // 快路径：无锁竞争读取未过期 token
        if let Some(pair) = self.read_fresh(now, margin).await {
            return Ok(pair);
        }

        // 慢路径：互斥串行化刷新并做 double-check，确保并发过期只触发一次 HTTP 请求
        let _guard = self.inner.refresh_lock.lock().await;
        let now_after_lock = Instant::now();
        if let Some(pair) = self.read_fresh(now_after_lock, margin).await {
            return Ok(pair);
        }

        let fetched = self.fetch_remote().await?;
        let out = ((*fetched.access_token).clone(), fetched.generation);
        *self.inner.cache.write().await = Some(fetched);
        Ok(out)
    }

    /// 返回格式化好的 `Authorization` 头值：`QQBot <access_token>`。
    pub async fn authorization_header(&self) -> Result<String, QqApiError> {
        let (header, _) = self.authorization_header_with_generation().await?;
        Ok(header)
    }

    /// 返回 `(Authorization 头值, generation)`。
    pub async fn authorization_header_with_generation(&self) -> Result<(String, u64), QqApiError> {
        let (token, generation) = self.get_token_with_generation().await?;
        Ok((format!("QQBot {token}"), generation))
    }

    /// 无条件清空缓存 token。
    pub async fn invalidate(&self) {
        *self.inner.cache.write().await = None;
    }

    /// 仅当当前缓存的 token 仍属于 `generation` 时才清空，避免迟到的旧 401 响应误清刚刷新的新 token。
    pub async fn invalidate_if_generation(&self, generation: u64) -> bool {
        let mut guard = self.inner.cache.write().await;
        if guard.as_ref().is_some_and(|c| c.generation == generation) {
            *guard = None;
            return true;
        }
        false
    }

    async fn read_fresh(&self, now: Instant, margin: Duration) -> Option<(String, u64)> {
        let guard = self.inner.cache.read().await;
        guard
            .as_ref()
            .filter(|c| c.is_fresh(now, margin))
            .map(|c| ((*c.access_token).clone(), c.generation))
    }

    async fn fetch_remote(&self) -> Result<CachedToken, QqApiError> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct TokenRequest<'a> {
            app_id: &'a str,
            client_secret: &'a str,
        }

        let payload = TokenRequest {
            app_id: &self.inner.config.app_id,
            client_secret: &self.inner.config.client_secret,
        };

        debug!(
            app_id = %self.inner.config.app_id,
            token_url = %self.inner.config.token_url,
            "refreshing QQ Bot access token"
        );

        let resp = self
            .inner
            .http
            .post(&self.inner.config.token_url)
            .json(&payload)
            .send()
            .await
            .map_err(|err| QqApiError::TokenFetch {
                status: err.status().map(|s| s.as_u16()),
                code: None,
                message: format!("token HTTP transport error: {err}"),
                trace_id: None,
            })?;
        let status = resp.status();
        let trace_id = extract_trace_id(resp.headers());
        let body_text = resp.text().await.map_err(|err| QqApiError::TokenFetch {
            status: Some(status.as_u16()),
            code: None,
            message: format!("failed to read token response body: {err}"),
            trace_id: trace_id.clone(),
        })?;

        let parsed: RawTokenResponse =
            serde_json::from_str(&body_text).map_err(|err| QqApiError::TokenFetch {
                status: Some(status.as_u16()),
                code: None,
                message: format!("invalid token response JSON: {err}"),
                trace_id: trace_id.clone(),
            })?;

        // 腾讯鉴权接口偶发返回 HTTP 200 但 body 携带非零 code + message
        if !status.is_success() || parsed.code.is_some_and(|c| c != 0) {
            return Err(QqApiError::TokenFetch {
                status: Some(status.as_u16()),
                code: parsed.code,
                message: parsed
                    .message
                    .unwrap_or_else(|| format!("unexpected HTTP status {}", status.as_u16())),
                trace_id,
            });
        }

        let access_token = parsed
            .access_token
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| QqApiError::TokenFetch {
                status: Some(status.as_u16()),
                code: parsed.code,
                message: "token response missing `access_token`".to_owned(),
                trace_id: trace_id.clone(),
            })?;

        let expires_in = parsed.expires_in.ok_or_else(|| QqApiError::TokenFetch {
            status: Some(status.as_u16()),
            code: parsed.code,
            message: "token response missing `expires_in`".to_owned(),
            trace_id,
        })?;

        let generation = self.inner.next_generation.fetch_add(1, Ordering::Relaxed);
        Ok(CachedToken {
            access_token: Zeroizing::new(access_token),
            generation,
            expires_at: Instant::now() + Duration::from_secs(expires_in),
        })
    }
}

impl fmt::Debug for TokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenManager")
            .field("app_id", &self.inner.config.app_id)
            .field("token_url", &self.inner.config.token_url)
            .field("refresh_margin", &self.inner.config.refresh_margin)
            .field("access_token", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Display for TokenManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "TokenManager(app_id={}, endpoint={})",
            self.inner.config.app_id, self.inner.config.token_url
        )
    }
}

#[derive(Deserialize)]
struct RawTokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default, deserialize_with = "deserialize_opt_u64_flexible")]
    expires_in: Option<u64>,
    #[serde(default)]
    code: Option<i64>,
    #[serde(default)]
    message: Option<String>,
}

fn deserialize_opt_u64_flexible<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OptNumOrStr {
        U64(u64),
        Str(String),
        Null,
    }

    match Option::<OptNumOrStr>::deserialize(deserializer)? {
        None | Some(OptNumOrStr::Null) => Ok(None),
        Some(OptNumOrStr::U64(n)) => Ok(Some(n)),
        Some(OptNumOrStr::Str(s)) => s
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| serde::de::Error::custom(format!("invalid expires_in value: {s}"))),
    }
}

pub(crate) fn extract_trace_id(headers: &reqwest::header::HeaderMap) -> Option<String> {
    headers
        .get(HEADER_TRACE_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}
