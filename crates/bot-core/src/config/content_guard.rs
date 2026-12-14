//! `[content_guard]` 群聊外链、未放行卡片与含外链文档守卫静态配置。

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// 默认违规禁言时长（60 秒）。
pub const DEFAULT_CONTENT_GUARD_MUTE_SECS: u64 = 60;
/// 允许配置的最大禁言时长（30 天）。
pub const MAX_CONTENT_GUARD_MUTE_SECS: u64 = 2_592_000;
/// 附件外链扫描默认单文件最大下载字节数（2 MiB）。
pub const DEFAULT_DOC_SCAN_MAX_BYTES: usize = 2 * 1024 * 1024;
/// 附件外链扫描允许配置的上限（10 MiB）。
pub const MAX_DOC_SCAN_MAX_BYTES: usize = 10 * 1024 * 1024;
/// 附件下载扫描默认超时（3000 ms）。
pub const DEFAULT_DOC_SCAN_TIMEOUT_MS: u64 = 3_000;
/// 附件下载扫描最小超时（500 ms）。
pub const MIN_DOC_SCAN_TIMEOUT_MS: u64 = 500;
/// 附件下载扫描最大超时（15000 ms）。
pub const MAX_DOC_SCAN_TIMEOUT_MS: u64 = 15_000;

/// `[content_guard]` 群聊内容守卫静态配置。
///
/// 安全默认：`enabled = false`，确保未显式启用的老配置与其他 Bot 实例零侵入、零误杀，
/// 且 `/外链守卫` 指令在未启用时静默忽略并从 `/help` 隐藏。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ContentGuardConfig {
    /// 模块总开关（默认 `false`）。
    #[serde(default)]
    pub enabled: bool,
    /// 模块启用后的默认群聊拦截开关（默认 `true`，支持在线按全局/单群切换）。
    #[serde(default = "default_true")]
    pub active: bool,
    /// 命中违规后的禁言时长（秒；默认 `60`，`0` 表示仅撤回不禁言，上限 30 天）。
    #[serde(default = "default_mute_secs")]
    pub mute_secs: u64,
    /// 是否拦截未放行卡片 / 小程序（默认 `true`）。
    #[serde(default = "default_true")]
    pub block_cards: bool,
    /// 是否检测并拦截含非白名单外链的文档（云文档链接 + 文档附件安全下载扫描，默认 `true`）。
    #[serde(default = "default_true")]
    pub block_doc_links: bool,
    /// 当文档附件无直链、超限、下载失败或加密无法扫描时是否直接拦截（默认 `false`）。
    #[serde(default)]
    pub block_unscannable_docs: bool,
    /// 撤回并禁言后是否在群内发送 1 条极简脱敏提示（绝不回显广告域名/链接，默认 `true`）。
    #[serde(default = "default_true")]
    pub notify_on_action: bool,
    /// 文档附件下载扫描最大字节上限（默认 2 MiB，上限 10 MiB）。
    #[serde(default = "default_doc_scan_max_bytes")]
    pub doc_scan_max_bytes: usize,
    /// 文档附件下载超时（毫秒；默认 3000，范围 `500..=15000`）。
    #[serde(default = "default_doc_scan_timeout_ms")]
    pub doc_scan_timeout_ms: u64,
    /// 静态追加白名单域名（与内置默认白名单合并）。
    #[serde(default)]
    pub extra_allowed_domains: Vec<String>,
    /// 静态黑名单域名（优先级高于白名单）。
    #[serde(default)]
    pub blocked_domains: Vec<String>,
}

impl Default for ContentGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            active: true,
            mute_secs: DEFAULT_CONTENT_GUARD_MUTE_SECS,
            block_cards: true,
            block_doc_links: true,
            block_unscannable_docs: false,
            notify_on_action: true,
            doc_scan_max_bytes: DEFAULT_DOC_SCAN_MAX_BYTES,
            doc_scan_timeout_ms: DEFAULT_DOC_SCAN_TIMEOUT_MS,
            extra_allowed_domains: Vec::new(),
            blocked_domains: Vec::new(),
        }
    }
}

impl ContentGuardConfig {
    /// 校验 `[content_guard]` 参数上下限与静态域名条目基础合法性。
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.mute_secs > MAX_CONTENT_GUARD_MUTE_SECS {
            return Err(CoreError::Config(format!(
                "content_guard.mute_secs ({}) exceeds max {}",
                self.mute_secs, MAX_CONTENT_GUARD_MUTE_SECS
            )));
        }
        if self.doc_scan_max_bytes == 0 || self.doc_scan_max_bytes > MAX_DOC_SCAN_MAX_BYTES {
            return Err(CoreError::Config(format!(
                "content_guard.doc_scan_max_bytes ({}) must be in 1..={}",
                self.doc_scan_max_bytes, MAX_DOC_SCAN_MAX_BYTES
            )));
        }
        if !(MIN_DOC_SCAN_TIMEOUT_MS..=MAX_DOC_SCAN_TIMEOUT_MS).contains(&self.doc_scan_timeout_ms)
        {
            return Err(CoreError::Config(format!(
                "content_guard.doc_scan_timeout_ms ({}) must be in {}..={}",
                self.doc_scan_timeout_ms, MIN_DOC_SCAN_TIMEOUT_MS, MAX_DOC_SCAN_TIMEOUT_MS
            )));
        }
        for (field, list) in [
            (
                "content_guard.extra_allowed_domains",
                &self.extra_allowed_domains,
            ),
            ("content_guard.blocked_domains", &self.blocked_domains),
        ] {
            for entry in list {
                let trimmed = entry.trim();
                if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
                    return Err(CoreError::Config(format!(
                        "invalid domain entry `{entry}` in `{field}`: must be non-empty without whitespace"
                    )));
                }
            }
        }
        Ok(())
    }
}

const fn default_true() -> bool {
    true
}

const fn default_mute_secs() -> u64 {
    DEFAULT_CONTENT_GUARD_MUTE_SECS
}

const fn default_doc_scan_max_bytes() -> usize {
    DEFAULT_DOC_SCAN_MAX_BYTES
}

const fn default_doc_scan_timeout_ms() -> u64 {
    DEFAULT_DOC_SCAN_TIMEOUT_MS
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HostConfig;

    #[test]
    fn default_config_is_disabled_and_valid() {
        let cfg = ContentGuardConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.active);
        assert_eq!(cfg.mute_secs, 60);
        assert!(cfg.block_cards);
        assert!(cfg.block_doc_links);
        assert!(!cfg.block_unscannable_docs);
        assert!(cfg.notify_on_action);
        assert_eq!(cfg.doc_scan_max_bytes, 2 * 1024 * 1024);
        assert_eq!(cfg.doc_scan_timeout_ms, 3000);
        cfg.validate().expect("default config must be valid");
    }

    #[test]
    fn validates_bounds_and_rejects_unknown_fields() {
        let mut cfg = ContentGuardConfig {
            mute_secs: MAX_CONTENT_GUARD_MUTE_SECS + 1,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        cfg.mute_secs = 0;
        cfg.doc_scan_timeout_ms = 100;
        assert!(cfg.validate().is_err());

        cfg.doc_scan_timeout_ms = 3000;
        cfg.doc_scan_max_bytes = MAX_DOC_SCAN_MAX_BYTES + 1;
        assert!(cfg.validate().is_err());

        let parsed = HostConfig::load_from_toml_with_env(
            r#"
            [content_guard]
            enabled = true
            mute_secs = 120
            extra_allowed_domains = ["example.org"]
            "#,
            |_| None,
        )
        .expect("valid TOML");
        assert!(parsed.content_guard.enabled);
        assert_eq!(parsed.content_guard.mute_secs, 120);
        assert_eq!(parsed.content_guard.extra_allowed_domains, vec!["example.org"]);

        let unknown = HostConfig::load_from_toml_with_env(
            "[content_guard]\nunknown_key = true\n",
            |_| None,
        );
        assert!(unknown.is_err());
    }
}
