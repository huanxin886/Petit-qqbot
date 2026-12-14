//! `service` 内部纯辅助函数（CSPRNG 6 位短码、URL 校验、Scope 解析与百分号编码）。

use bot_core::{GithubConfig, validate_https_or_loopback_url};
use zeroize::Zeroizing;

use crate::error::GithubIdentityError;

/// 使用拒绝采样（rejection sampling）生成均匀分布的 6 位数字一次性短码（`000000..=999999`），消除取模偏差。
pub(crate) fn generate_6digit_short_code() -> Result<Zeroizing<String>, GithubIdentityError> {
    const RANGE: u32 = 1_000_000;
    const LIMIT: u32 = (u32::MAX / RANGE) * RANGE;
    let mut buf = [0u8; 4];
    loop {
        getrandom::getrandom(&mut buf).map_err(|err| {
            GithubIdentityError::Core(bot_core::CoreError::Crypto(format!(
                "short code RNG failure: {err}"
            )))
        })?;
        let candidate = u32::from_be_bytes(buf);
        if candidate < LIMIT {
            return Ok(Zeroizing::new(format!("{:06}", candidate % RANGE)));
        }
    }
}

pub(crate) fn validate_github_base_urls(config: &GithubConfig) -> Result<(), GithubIdentityError> {
    validate_https_or_loopback_url("github.api_base_url", &config.api_base_url)
        .map_err(|e| GithubIdentityError::Config(e.to_string()))?;
    validate_https_or_loopback_url("github.oauth_base_url", &config.oauth_base_url)
        .map_err(|e| GithubIdentityError::Config(e.to_string()))?;
    Ok(())
}

pub(crate) fn parse_scope_list(raw: Option<&str>, fallback: &[String]) -> Vec<String> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => s
            .split([',', ' '])
            .map(str::trim)
            .filter(|item| !item.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
        None => fallback.to_vec(),
    }
}

pub(crate) fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0F) as usize]));
        }
    }
    out
}

pub(crate) fn normalize_base_url(raw: Option<String>) -> Option<String> {
    raw.map(|u| u.trim().trim_end_matches('/').to_owned())
        .filter(|u| !u.is_empty())
}
