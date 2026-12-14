//! QQ 官方 HTTP Webhook Ed25519 签名与严格验签（RFC 8032）。
//!
//! 算法参考：QQ 机器人官方文档《Webhook 接入 - 签名算法》：
//! 1. 将 `app_secret`（即 `BotSecret`）UTF-8 字节作为种子：不足 32 字节时循环拼接并截断到 32 字节，
//!    超过或等于 32 字节时取前 32 字节。
//! 2. `op = 13` 回调验证：签名消息为 `event_ts || plain_token`，输出小写 hex。
//! 3. 普通 Webhook 请求校验：签名消息为 `X-Signature-Timestamp || raw_body`，使用 `verify_strict`
//!    防止非规范 Ed25519 签名延展攻击。

use ed25519_dalek::{Signature, Signer, SigningKey};
use qq_official_types::CallbackVerifyResponse;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::WebhookAuthError;

/// Webhook Ed25519 签名请求头名（小写规范形式）。
pub const HEADER_SIGNATURE: &str = "x-signature-ed25519";
/// Webhook 时间戳请求头名（小写规范形式）。
pub const HEADER_TIMESTAMP: &str = "x-signature-timestamp";
/// Webhook 归属机器人 AppID 请求头名（小写规范形式）。
pub const HEADER_BOT_APPID: &str = "x-bot-appid";
/// 默认允许的最大时钟偏差（秒）：±5 分钟。
pub const DEFAULT_MAX_SKEW_SECS: u64 = 300;

/// 从 `app_secret` 派生 Ed25519 [`SigningKey`]，中间 32 字节 seed 退出作用域时自动清零。
///
/// 若 `app_secret` 为空返回 [`WebhookAuthError::EmptySecret`]。
pub fn try_derive_signing_key(app_secret: &str) -> Result<SigningKey, WebhookAuthError> {
    let secret_bytes = app_secret.as_bytes();
    if secret_bytes.is_empty() {
        return Err(WebhookAuthError::EmptySecret);
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    let mut written = 0usize;
    while written < 32 {
        let remain = 32 - written;
        let copy_len = remain.min(secret_bytes.len());
        seed[written..written + copy_len].copy_from_slice(&secret_bytes[..copy_len]);
        written += copy_len;
    }

    Ok(SigningKey::from_bytes(&seed))
}

/// 从非空 `app_secret` 派生 Ed25519 [`SigningKey`]。
///
/// # Panics
/// 当 `app_secret` 为空字符串时 panic；外部输入场景请优先使用 [`try_derive_signing_key`]。
#[must_use]
pub fn derive_signing_key(app_secret: &str) -> SigningKey {
    try_derive_signing_key(app_secret).expect("app_secret must not be empty")
}

/// 为 `op = 13` 回调地址验证生成 Ed25519 签名响应。
#[must_use]
pub fn sign_callback_verify(
    app_secret: &str,
    plain_token: &str,
    event_ts: &str,
) -> CallbackVerifyResponse {
    let key = derive_signing_key(app_secret);
    let mut msg = Vec::with_capacity(event_ts.len() + plain_token.len());
    msg.extend_from_slice(event_ts.as_bytes());
    msg.extend_from_slice(plain_token.as_bytes());
    let sig = key.sign(&msg);
    CallbackVerifyResponse {
        plain_token: plain_token.to_owned(),
        signature: hex::encode(sig.to_bytes()),
    }
}

/// 对任意 Webhook `timestamp + raw_body` 生成小写 hex Ed25519 签名（供 `bot-cli` 本地回放与测试复用）。
#[must_use]
pub fn sign_webhook_request(app_secret: &str, timestamp: &str, raw_body: &[u8]) -> String {
    let key = derive_signing_key(app_secret);
    let mut msg = Vec::with_capacity(timestamp.len() + raw_body.len());
    msg.extend_from_slice(timestamp.as_bytes());
    msg.extend_from_slice(raw_body);
    let sig = key.sign(&msg);
    hex::encode(sig.to_bytes())
}

/// 严格校验 QQ Webhook 请求的 Ed25519 签名与时间戳窗口。
///
/// - `max_skew_secs == 0` 时跳过时间窗口校验（仅要求 `timestamp` 非空）。
/// - 使用 `ed25519-dalek` 的 `verify_strict` 强制 RFC 8032 规范点/标量编码。
pub fn verify_webhook_request(
    app_secret: &str,
    signature_hex: &str,
    timestamp: &str,
    raw_body: &[u8],
    now_unix: i64,
    max_skew_secs: u64,
) -> Result<(), WebhookAuthError> {
    let key = try_derive_signing_key(app_secret)?;

    let sig_trimmed = signature_hex.trim();
    if sig_trimmed.is_empty() {
        return Err(WebhookAuthError::MissingSignature);
    }

    if timestamp.is_empty() {
        return Err(WebhookAuthError::InvalidTimestamp);
    }

    if max_skew_secs > 0 {
        let parsed_ts = timestamp
            .trim()
            .parse::<i64>()
            .map_err(|_| WebhookAuthError::InvalidTimestamp)?;
        let skew_secs = now_unix.abs_diff(parsed_ts);
        if skew_secs > max_skew_secs {
            return Err(WebhookAuthError::TimestampSkewExceeded {
                skew_secs,
                max_skew_secs,
            });
        }
    }

    let decoded = hex::decode(sig_trimmed).map_err(|_| WebhookAuthError::InvalidSignatureHex)?;
    let sig_bytes: [u8; 64] =
        decoded
            .as_slice()
            .try_into()
            .map_err(|_| WebhookAuthError::InvalidSignatureLength {
                actual: decoded.len(),
            })?;
    let signature = Signature::from_bytes(&sig_bytes);

    let mut msg = Vec::with_capacity(timestamp.len() + raw_body.len());
    msg.extend_from_slice(timestamp.as_bytes());
    msg.extend_from_slice(raw_body);

    key.verifying_key()
        .verify_strict(&msg, &signature)
        .map_err(|_| WebhookAuthError::SignatureMismatch)
}

/// 常量时间校验 `X-Bot-Appid` 请求头是否匹配当前配置的 `app_id`。
pub fn verify_bot_appid(
    expected_app_id: &str,
    header_app_id: Option<&str>,
) -> Result<(), WebhookAuthError> {
    let Some(actual) = header_app_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(WebhookAuthError::AppIdMismatch);
    };
    if bool::from(expected_app_id.as_bytes().ct_eq(actual.as_bytes())) {
        Ok(())
    } else {
        Err(WebhookAuthError::AppIdMismatch)
    }
}
