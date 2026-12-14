//! GitHub Webhook `X-Hub-Signature-256` 双密钥平滑轮换常量时间验签。

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

/// 严格基于原始请求体字节校验 `X-Hub-Signature-256: sha256=<64-hex>`。
///
/// 支持双密钥平滑轮换：同时校验当前 `secret` 与可选上一版 `previous_secret`，
/// 两者均采用 `subtle::ConstantTimeEq` 进行 32 字节摘要比对，不因首密钥失败提前暴露时序差异。
#[must_use]
pub fn verify_github_webhook_signature(
    secret: &str,
    previous_secret: Option<&str>,
    sig_header: &str,
    raw_body: &[u8],
) -> bool {
    let Some(hex_sig) = sig_header.trim().strip_prefix("sha256=") else {
        return false;
    };
    if hex_sig.len() != 64 {
        return false;
    }
    let Ok(candidate) = hex::decode(hex_sig) else {
        return false;
    };
    if candidate.len() != 32 {
        return false;
    }

    let primary_ok = if secret.is_empty() {
        false
    } else {
        let tag = compute_hmac_sha256(secret.as_bytes(), raw_body);
        bool::from(tag.as_slice().ct_eq(candidate.as_slice()))
    };

    let previous_ok = match previous_secret {
        Some(prev) if !prev.is_empty() => {
            let tag = compute_hmac_sha256(prev.as_bytes(), raw_body);
            bool::from(tag.as_slice().ct_eq(candidate.as_slice()))
        }
        _ => false,
    };

    primary_ok || previous_ok
}

/// 生成 `sha256=<hex>` 格式的 Webhook 签名头（供测试与本地调试使用）。
#[must_use]
pub fn sign_github_webhook_body(secret: &str, raw_body: &[u8]) -> String {
    let tag = compute_hmac_sha256(secret.as_bytes(), raw_body);
    format!("sha256={}", hex::encode(tag))
}

fn compute_hmac_sha256(key: &[u8], body: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(body);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes.as_slice());
    out
}
