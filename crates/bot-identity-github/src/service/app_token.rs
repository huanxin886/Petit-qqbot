//! GitHub App 安装令牌签发：用宿主已配置的 App 私钥签 RS256 JWT，换取 installation
//! access token 并按 installation 缓存在进程内存里。
//!
//! 背景：GitHub 的 push Webhook / Public Events 载荷都不带行级增删数据，卡片上的
//! `+N -M` 只能来自 `GET /repos/{owner}/{repo}/compare/{base}...{head}`；私有仓库
//! 匿名请求一律 404，因此受控只读代理必须能用 App 身份鉴权。
//!
//! 安全边界：App 私钥只从配置/环境变量读取；签发出的 installation token 以
//! `Zeroizing<String>` 保存在内存，提前 5 分钟刷新，不落库、不写日志、不回传给插件。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use reqwest::StatusCode;
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use serde_json::{Value, json};
use tracing::warn;
use zeroize::Zeroizing;

use super::{GITHUB_API_VERSION, GithubIdentityService, USER_AGENT};
use crate::error::GithubIdentityError;

/// App JWT 有效期（GitHub 上限 10 分钟，这里留 60 秒余量）。
const APP_JWT_TTL_SECS: i64 = 540;
/// 把 `iat` 回拨 60 秒，规避宿主与 GitHub 之间的时钟漂移。
const APP_JWT_BACKDATE_SECS: i64 = 60;
/// 安装令牌提前 5 分钟刷新，避免请求发出时刚好过期。
const TOKEN_REFRESH_MARGIN_SECS: i64 = 300;
/// 取不到 `expires_at` 时的保守兜底有效期（GitHub 实际为 1 小时）。
const TOKEN_FALLBACK_TTL_SECS: i64 = 3300;

/// installation token 与仓库→installation 映射的进程内缓存。
#[derive(Clone, Default)]
pub(super) struct InstallationTokenCache {
    tokens: Arc<Mutex<HashMap<u64, CachedToken>>>,
    installations: Arc<Mutex<HashMap<String, u64>>>,
}

struct CachedToken {
    token: Zeroizing<String>,
    expires_at: i64,
}

impl InstallationTokenCache {
    fn cached_token(&self, installation_id: u64, now: i64) -> Option<Zeroizing<String>> {
        let guard = self
            .tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard
            .get(&installation_id)
            .filter(|entry| entry.expires_at - TOKEN_REFRESH_MARGIN_SECS > now)
            .map(|entry| entry.token.clone())
    }

    fn store_token(&self, installation_id: u64, token: Zeroizing<String>, expires_at: i64) {
        let mut guard = self
            .tokens
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(
            installation_id,
            CachedToken {
                token,
                expires_at,
            },
        );
    }

    fn known_installation(&self, repo_key: &str) -> Option<u64> {
        let guard = self
            .installations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.get(repo_key).copied()
    }

    fn remember_installation(&self, repo_key: String, installation_id: u64) {
        let mut guard = self
            .installations
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        guard.insert(repo_key, installation_id);
    }
}

impl GithubIdentityService {
    /// 是否已具备签发 App JWT 的最小配置：私钥 + `iss`（App ID 优先，回退 client ID）。
    ///
    /// GitHub 文档允许 `iss` 使用 client ID 且推荐这样做，因此只配了 `client_id`
    /// 的部署也能工作，不需要额外补 `app_id`。
    pub(super) fn app_jwt_issuer(&self) -> Option<String> {
        let issuer = self
            .config
            .app_id
            .map(|id| id.to_string())
            .or_else(|| {
                self.config
                    .client_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            })?;
        let key = self.config.resolve_app_private_key_pem()?;
        if key.trim().is_empty() {
            return None;
        }
        Some(issuer)
    }

    /// 取仓库所属 installation 的 access token（命中缓存时不发网络请求）。
    pub(super) async fn app_installation_token(
        &self,
        owner: &str,
        repo: Option<&str>,
    ) -> Result<Zeroizing<String>, GithubIdentityError> {
        validate_owner_repo_segment(owner)?;
        if let Some(name) = repo {
            validate_owner_repo_segment(name)?;
        }
        let issuer = self.app_jwt_issuer().ok_or_else(|| {
            GithubIdentityError::Config(
                "GitHub App private key or app_id/client_id is not configured".to_owned(),
            )
        })?;
        let repo_key = format!(
            "{}/{}",
            owner.to_ascii_lowercase(),
            repo.unwrap_or_default().to_ascii_lowercase()
        );
        let now = Utc::now().timestamp();

        if let Some(installation_id) = self.app_tokens.known_installation(&repo_key) {
            if let Some(token) = self.app_tokens.cached_token(installation_id, now) {
                return Ok(token);
            }
            let jwt = self.app_jwt(&issuer)?;
            return self.mint_installation_token(installation_id, &jwt).await;
        }

        let jwt = self.app_jwt(&issuer)?;
        let installation_id = self.resolve_installation_id(owner, repo, &jwt).await?;
        self.app_tokens
            .remember_installation(repo_key, installation_id);
        self.mint_installation_token(installation_id, &jwt).await
    }

    fn app_jwt(&self, issuer: &str) -> Result<Zeroizing<String>, GithubIdentityError> {
        let pem = self
            .config
            .resolve_app_private_key_pem()
            .ok_or_else(|| {
                GithubIdentityError::Config("GitHub App private key is not configured".to_owned())
            })?;
        let claims = app_jwt_claims(issuer, Utc::now().timestamp());
        sign_app_jwt(&pem, &claims)
    }

    /// `GET /repos/{owner}/{repo}/installation`（无 repo 时回退 org / user 两种路径）。
    async fn resolve_installation_id(
        &self,
        owner: &str,
        repo: Option<&str>,
        jwt: &str,
    ) -> Result<u64, GithubIdentityError> {
        let base = self.config.api_base_url.trim_end_matches('/');
        let mut candidates = Vec::with_capacity(2);
        match repo {
            Some(name) => candidates.push(format!("/repos/{owner}/{name}/installation")),
            None => {
                candidates.push(format!("/orgs/{owner}/installation"));
                candidates.push(format!("/users/{owner}/installation"));
            }
        }

        let mut last_status = StatusCode::NOT_FOUND;
        for path in candidates {
            let resp = self
                .http
                .get(format!("{base}{path}"))
                .header(reqwest::header::USER_AGENT, USER_AGENT)
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
                .bearer_auth(jwt)
                .send()
                .await?;
            last_status = resp.status();
            if !last_status.is_success() {
                continue;
            }
            let data: Value = resp.json().await?;
            if let Some(id) = data.get("id").and_then(Value::as_u64) {
                return Ok(id);
            }
        }
        Err(GithubIdentityError::Upstream {
            status: last_status.as_u16(),
            message: format!("GitHub App is not installed on {owner}/{}", repo.unwrap_or("")),
        })
    }

    /// `POST /app/installations/{id}/access_tokens`。
    async fn mint_installation_token(
        &self,
        installation_id: u64,
        jwt: &str,
    ) -> Result<Zeroizing<String>, GithubIdentityError> {
        let base = self.config.api_base_url.trim_end_matches('/');
        let resp = self
            .http
            .post(format!(
                "{base}/app/installations/{installation_id}/access_tokens"
            ))
            .header(reqwest::header::USER_AGENT, USER_AGENT)
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .bearer_auth(jwt)
            .send()
            .await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(GithubIdentityError::Upstream {
                status: status.as_u16(),
                message: "failed to mint GitHub App installation token".to_owned(),
            });
        }
        let data: Value = resp.json().await?;
        let raw = data
            .get("token")
            .and_then(Value::as_str)
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| {
                GithubIdentityError::Upstream {
                    status: status.as_u16(),
                    message: "installation token missing in GitHub response".to_owned(),
                }
            })?;
        let now = Utc::now().timestamp();
        let expires_at = data
            .get("expires_at")
            .and_then(Value::as_str)
            .and_then(|raw| DateTime::parse_from_rfc3339(raw).ok())
            .map_or(now + TOKEN_FALLBACK_TTL_SECS, |ts| ts.timestamp());
        let token = Zeroizing::new(raw.to_owned());
        self.app_tokens
            .store_token(installation_id, token.clone(), expires_at);
        Ok(token)
    }

    /// 受控只读代理的鉴权令牌：显式传入优先，其次 App installation token。
    ///
    /// 未配置 App 私钥时返回 `Ok(None)`，调用方按匿名公开读继续（历史行为），
    /// 只有配置了 App 但签发失败才告警——避免公开仓库场景刷日志。
    pub(super) async fn read_bearer_token(
        &self,
        owner: &str,
        repo: Option<&str>,
        explicit: Option<&str>,
    ) -> Option<Zeroizing<String>> {
        if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            return Some(Zeroizing::new(raw.to_owned()));
        }
        self.app_jwt_issuer()?;        match self.app_installation_token(owner, repo).await {
            Ok(token) => Some(token),
            Err(err) => {
                warn!(
                    owner = %owner,
                    repo = repo.unwrap_or(""),
                    error = %err,
                    "GitHub App installation token unavailable; falling back to anonymous read"
                );
                None
            }
        }
    }
}

/// 生成 App JWT 的声明（`iat` 回拨、`exp` ≤ 10 分钟，`iss` 可为 App ID 或 client ID）。
fn app_jwt_claims(issuer: &str, now: i64) -> Value {
    json!({
        "iat": now - APP_JWT_BACKDATE_SECS,
        "exp": now + APP_JWT_TTL_SECS,
        "iss": issuer,
    })
}

/// 校验 owner / repo 路径段：只允许 GitHub 合法字符，杜绝路径穿越与 URL 注入。
fn validate_owner_repo_segment(seg: &str) -> Result<(), GithubIdentityError> {
    let ok = !seg.is_empty()
        && seg.len() <= 100
        && seg != "."
        && seg != ".."
        && seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if ok {
        Ok(())
    } else {
        Err(GithubIdentityError::InvalidPath(format!(
            "invalid owner/repo segment `{seg}`"
        )))
    }
}

/// 从 PEM 文本提取 DER 与编码类型（`true` 表示 PKCS#8）。
///
/// GitHub App 下载的私钥是 PKCS#1（`BEGIN RSA PRIVATE KEY`），也允许用户自行
/// 转成 PKCS#8（`BEGIN PRIVATE KEY`），两种都要支持。
fn pem_der(pem: &str) -> Result<(Vec<u8>, bool), GithubIdentityError> {
    // 环境变量里常把 PEM 存成单行并带 `\n` 转义，这里先还原成真实换行。
    let normalized;
    let pem = if pem.contains("\\n") && !pem.contains('\n') {
        normalized = pem.replace("\\n", "\n");
        normalized.as_str()
    } else {
        pem
    };
    let (label, is_pkcs8) = if pem.contains("-----BEGIN RSA PRIVATE KEY-----") {
        ("RSA PRIVATE KEY", false)
    } else if pem.contains("-----BEGIN PRIVATE KEY-----") {
        ("PRIVATE KEY", true)
    } else {
        return Err(GithubIdentityError::Config(
            "unsupported GitHub App private key PEM label".to_owned(),
        ));
    };
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = pem.find(&begin).ok_or_else(|| {
        GithubIdentityError::Config("private key PEM is missing BEGIN marker".to_owned())
    })? + begin.len();
    let stop = pem[start..].find(&end).ok_or_else(|| {
        GithubIdentityError::Config("private key PEM is missing END marker".to_owned())
    })? + start;
    let body: String = pem[start..stop]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let der = STANDARD.decode(body).map_err(|_| {
        GithubIdentityError::Config("private key PEM body is not valid base64".to_owned())
    })?;
    Ok((der, is_pkcs8))
}

/// 用 App 私钥签发 RS256 JWT（`header.payload.signature`，各段 base64url 无填充）。
fn sign_app_jwt(pem: &str, claims: &Value) -> Result<Zeroizing<String>, GithubIdentityError> {
    let header = json!({"alg": "RS256", "typ": "JWT"});
    let encode = |value: &Value| {
        serde_json::to_vec(value)
            .map(|raw| URL_SAFE_NO_PAD.encode(raw))
            .map_err(|_| {
                GithubIdentityError::Config("failed to serialize GitHub App JWT".to_owned())
            })
    };
    let signing_input = format!("{}.{}", encode(&header)?, encode(claims)?);

    let (der, is_pkcs8) = pem_der(pem)?;
    let key = if is_pkcs8 {
        RsaKeyPair::from_pkcs8(&der)
    } else {
        RsaKeyPair::from_der(&der)
    }
    .map_err(|_| GithubIdentityError::Config("invalid GitHub App private key".to_owned()))?;

    let mut signature = vec![0u8; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        signing_input.as_bytes(),
        &mut signature,
    )
    .map_err(|_| GithubIdentityError::Config("failed to sign GitHub App JWT".to_owned()))?;

    Ok(Zeroizing::new(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(&signature)
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_der_rejects_unknown_label_and_bad_base64() {
        assert!(matches!(
            pem_der("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"),
            Err(GithubIdentityError::Config(_))
        ));
        assert!(matches!(
            pem_der("-----BEGIN RSA PRIVATE KEY-----\n!!not-base64!!\n-----END RSA PRIVATE KEY-----"),
            Err(GithubIdentityError::Config(_))
        ));
        assert!(matches!(
            pem_der("-----BEGIN RSA PRIVATE KEY-----\nAAAA\n"),
            Err(GithubIdentityError::Config(_))
        ));
    }

    #[test]
    fn pem_der_detects_pkcs1_and_pkcs8() {
        let pkcs1 = "-----BEGIN RSA PRIVATE KEY-----\nQUJD\n-----END RSA PRIVATE KEY-----";
        let (der, is_pkcs8) = pem_der(pkcs1).unwrap();
        assert_eq!(der, b"ABC");
        assert!(!is_pkcs8);

        let pkcs8 = "-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----";
        let (der, is_pkcs8) = pem_der(pkcs8).unwrap();
        assert_eq!(der, b"ABC");
        assert!(is_pkcs8);
    }

    #[test]
    fn pem_der_accepts_single_line_env_escaped_keys() {
        let escaped = "-----BEGIN PRIVATE KEY-----\\nQUJD\\n-----END PRIVATE KEY-----";
        let (der, is_pkcs8) = pem_der(escaped).unwrap();
        assert_eq!(der, b"ABC");
        assert!(is_pkcs8);
    }

    #[test]
    fn jwt_claims_backdate_iat_and_cap_exp() {
        let claims = app_jwt_claims("Iv1.test", 1_700_000_000);
        assert_eq!(claims["iss"], "Iv1.test");
        assert_eq!(claims["iat"], 1_700_000_000 - APP_JWT_BACKDATE_SECS);
        assert_eq!(claims["exp"], 1_700_000_000 + APP_JWT_TTL_SECS);
        const _: () = assert!(APP_JWT_TTL_SECS <= 600, "GitHub 要求 exp 不超过 10 分钟");
    }

    #[test]
    fn owner_repo_segment_blocks_traversal() {
        assert!(validate_owner_repo_segment("example-org").is_ok());
        assert!(validate_owner_repo_segment("Hx-qqbot_2.v1").is_ok());
        for bad in ["", ".", "..", "a/b", "a b", "a\\b", "a?b", "a%2fb"] {
            assert!(
                validate_owner_repo_segment(bad).is_err(),
                "{bad} should be rejected"
            );
        }
    }
}
