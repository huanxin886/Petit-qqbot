//! `[release_push]` GitHub Release 新版本 APK 自动推送到 QQ 群的静态配置。
//!
//! QQ AppID/Secret 复用 `[[bots]]`（按 `bot_id` 选择），GitHub Webhook 验签密钥复用 `[github]`，
//! 这里不再重复定义凭据，避免同一密钥出现两份来源而发生漂移。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{env_non_empty, parse_env_bool, parse_env_num, split_csv, validate_http_url};
use crate::error::CoreError;

/// QQ 群文件（`file_type = 4`）官方硬上限 200 MiB。
pub const MAX_RELEASE_PUSH_FILE_BYTES: u64 = 200 * 1024 * 1024;
/// 轮询间隔下限：GitHub 未鉴权 API 每小时 60 次，过密轮询会把配额耗尽。
pub const MIN_RELEASE_PUSH_POLL_SECS: u64 = 60;
/// 更新摘要允许配置的最大字符数（QQ 文本消息过长会被截断或拒发）。
pub const MAX_RELEASE_PUSH_SUMMARY_CHARS: usize = 2000;

/// `[release_push]` 配置段。默认 `enabled = false`，老配置零侵入。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleasePushConfig {
    #[serde(default)]
    pub enabled: bool,
    /// 用于发信的逻辑 Bot（对应 `[[bots]].id`）。
    #[serde(default = "default_bot_id")]
    pub bot_id: String,
    /// 监听的 GitHub 仓库 `owner/name`（比较时忽略大小写）。
    #[serde(default = "default_repo")]
    pub repo: String,
    /// APK 资产文件名通配（仅支持 `*`）。
    #[serde(default = "default_asset_glob")]
    pub asset_glob: String,
    /// tag 含任一子串即视为预览版跳过（手动 `force` 可越过）。
    #[serde(default = "default_skip_tag_substrings")]
    pub skip_tag_substrings: Vec<String>,
    #[serde(default = "default_true")]
    pub skip_drafts: bool,
    /// 正式推送目标群 openid 列表（环境变量 `TARGET_GROUP_OPENIDS` 可覆盖）。
    #[serde(default)]
    pub target_group_openids: Vec<String>,
    /// 测试群 openid（环境变量 `TEST_GROUP_OPENID` 可覆盖）。
    #[serde(default)]
    pub test_group_openid: Option<String>,
    /// 轮询兜底间隔（秒），`0` 关闭轮询。
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    /// 首次运行（KV 无记录）是否把当前最新版推出去；默认只记种子，防止上线即刷旧版。
    #[serde(default)]
    pub push_existing_on_first_run: bool,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    /// 文字通知里附带的国内镜像下载页。
    #[serde(default = "default_mirror_url")]
    pub mirror_url: String,
    #[serde(default = "default_summary_max_chars")]
    pub summary_max_chars: usize,
    /// `.apk` 被 QQ 以格式/风控拒收时，是否改用不压缩 ZIP 重新上传一次。
    #[serde(default = "default_true")]
    pub zip_fallback: bool,
    /// 下载与打包临时目录；缺省为 `<db_path 所在目录>/tmp/release_push`。
    #[serde(default)]
    pub temp_dir: Option<PathBuf>,
}

impl Default for ReleasePushConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_id: default_bot_id(),
            repo: default_repo(),
            asset_glob: default_asset_glob(),
            skip_tag_substrings: default_skip_tag_substrings(),
            skip_drafts: true,
            target_group_openids: Vec::new(),
            test_group_openid: None,
            poll_interval_secs: default_poll_interval_secs(),
            push_existing_on_first_run: false,
            max_file_bytes: default_max_file_bytes(),
            mirror_url: default_mirror_url(),
            summary_max_chars: default_summary_max_chars(),
            zip_fallback: true,
            temp_dir: None,
        }
    }
}

impl ReleasePushConfig {
    /// 解析实际临时目录（强制隔离在 `release_push` 子目录下，防止把用户数据目录当作临时目录误删）。
    #[must_use]
    pub fn resolved_temp_dir(&self, db_path: &Path) -> PathBuf {
        if let Some(dir) = &self.temp_dir {
            if dir.file_name().and_then(|s| s.to_str()) == Some("release_push") {
                return dir.clone();
            }
            return dir.join("release_push");
        }
        db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join("tmp")
            .join("release_push")
    }

    /// 校验字段格式与上下限（模块未启用时跳过，避免共享环境变量/旧占位值阻断宿主启动）。
    pub fn validate(&self) -> Result<(), CoreError> {
        if !self.enabled {
            return Ok(());
        }
        if self.bot_id.trim().is_empty() {
            return Err(cfg_err("release_push.bot_id must not be empty"));
        }
        if !is_valid_repo(&self.repo) {
            return Err(cfg_err(format!(
                "release_push.repo `{}` must look like `owner/name`",
                self.repo
            )));
        }
        let glob = self.asset_glob.trim();
        if glob.is_empty() || glob.contains('/') || glob.contains('\\') {
            return Err(cfg_err(
                "release_push.asset_glob must be a non-empty file name pattern",
            ));
        }
        if self.skip_tag_substrings.iter().any(|s| s.is_empty()) {
            return Err(cfg_err(
                "release_push.skip_tag_substrings must not contain empty entries",
            ));
        }
        for gid in self
            .target_group_openids
            .iter()
            .chain(self.test_group_openid.iter())
        {
            if !is_valid_group_openid(gid) {
                return Err(cfg_err(format!(
                    "release_push group openid `{gid}` contains invalid characters"
                )));
            }
        }
        if self.poll_interval_secs != 0 && self.poll_interval_secs < MIN_RELEASE_PUSH_POLL_SECS {
            return Err(cfg_err(format!(
                "release_push.poll_interval_secs must be 0 or >= {MIN_RELEASE_PUSH_POLL_SECS}"
            )));
        }
        if self.max_file_bytes == 0 || self.max_file_bytes > MAX_RELEASE_PUSH_FILE_BYTES {
            return Err(cfg_err(format!(
                "release_push.max_file_bytes must be in 1..={MAX_RELEASE_PUSH_FILE_BYTES}"
            )));
        }
        if self.summary_max_chars == 0 || self.summary_max_chars > MAX_RELEASE_PUSH_SUMMARY_CHARS {
            return Err(cfg_err(format!(
                "release_push.summary_max_chars must be in 1..={MAX_RELEASE_PUSH_SUMMARY_CHARS}"
            )));
        }
        if !self.mirror_url.trim().is_empty() {
            validate_http_url("release_push.mirror_url", self.mirror_url.trim())?;
        }
        Ok(())
    }

    /// 应用环境变量覆盖：先确定 `ENABLED`，仅在启用时读取群列表等其余变量，确保关闭状态零侵入。
    pub(super) fn apply_env_overrides<F>(&mut self, env_get: &F) -> Result<(), CoreError>
    where
        F: Fn(&str) -> Option<String>,
    {
        const P: &str = "HX_QQBOT__RELEASE_PUSH__";
        let key = format!("{P}ENABLED");
        if let Some(v) = env_non_empty(env_get, &key) {
            self.enabled = parse_env_bool(&key, &v)?;
        }
        if !self.enabled {
            return Ok(());
        }
        for key in ["TARGET_GROUP_OPENIDS", &format!("{P}TARGET_GROUP_OPENIDS")] {
            if let Some(v) = env_non_empty(env_get, key) {
                self.target_group_openids = split_csv(&v);
            }
        }
        for key in ["TEST_GROUP_OPENID", &format!("{P}TEST_GROUP_OPENID")] {
            if let Some(v) = env_non_empty(env_get, key) {
                self.test_group_openid = Some(v.trim().to_owned());
            }
        }
        if let Some(v) = env_non_empty(env_get, &format!("{P}BOT_ID")) {
            self.bot_id = v.trim().to_owned();
        }
        if let Some(v) = env_non_empty(env_get, &format!("{P}REPO")) {
            self.repo = v.trim().to_owned();
        }
        if let Some(v) = env_non_empty(env_get, &format!("{P}ASSET_GLOB")) {
            self.asset_glob = v.trim().to_owned();
        }
        let key = format!("{P}POLL_INTERVAL_SECS");
        if let Some(v) = env_non_empty(env_get, &key) {
            self.poll_interval_secs = parse_env_num(&key, &v)?;
        }
        let key = format!("{P}PUSH_EXISTING_ON_FIRST_RUN");
        if let Some(v) = env_non_empty(env_get, &key) {
            self.push_existing_on_first_run = parse_env_bool(&key, &v)?;
        }
        let key = format!("{P}MAX_FILE_BYTES");
        if let Some(v) = env_non_empty(env_get, &key) {
            self.max_file_bytes = parse_env_num(&key, &v)?;
        }
        if let Some(v) = env_non_empty(env_get, &format!("{P}MIRROR_URL")) {
            self.mirror_url = v.trim().to_owned();
        }
        let key = format!("{P}ZIP_FALLBACK");
        if let Some(v) = env_non_empty(env_get, &key) {
            self.zip_fallback = parse_env_bool(&key, &v)?;
        }
        if let Some(v) = env_non_empty(env_get, &format!("{P}TEMP_DIR")) {
            self.temp_dir = Some(PathBuf::from(v.trim()));
        }
        Ok(())
    }
}

/// QQ 群 openid 由大写十六进制/字母数字构成；只放行安全字符，防止拼进 URL 路径时注入。
#[must_use]
pub fn is_valid_group_openid(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_valid_repo(raw: &str) -> bool {
    let Some((owner, name)) = raw.split_once('/') else {
        return false;
    };
    let ok = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    ok(owner) && ok(name)
}

fn cfg_err(msg: impl Into<String>) -> CoreError {
    CoreError::Config(msg.into())
}

const fn default_true() -> bool {
    true
}
fn default_bot_id() -> String {
    "main".to_owned()
}
fn default_repo() -> String {
    "example-org/example-app".to_owned()
}
fn default_asset_glob() -> String {
    "*-arm64-v8a.apk".to_owned()
}
fn default_skip_tag_substrings() -> Vec<String> {
    vec!["-preview.".to_owned(), ".preview.".to_owned()]
}
const fn default_poll_interval_secs() -> u64 {
    600
}
const fn default_max_file_bytes() -> u64 {
    MAX_RELEASE_PUSH_FILE_BYTES
}
fn default_mirror_url() -> String {
    String::new()
}
const fn default_summary_max_chars() -> usize {
    500
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HostConfig;

    #[test]
    fn defaults_are_disabled_and_valid() {
        let cfg = ReleasePushConfig::default();
        assert!(!cfg.enabled);
        assert_eq!(cfg.repo, "example-org/example-app");
        assert_eq!(cfg.bot_id, "main");
        assert_eq!(cfg.max_file_bytes, 200 * 1024 * 1024);
        assert_eq!(cfg.poll_interval_secs, 600);
        assert!(cfg.zip_fallback && cfg.skip_drafts && !cfg.push_existing_on_first_run);
        cfg.validate().unwrap();
        assert_eq!(
            cfg.resolved_temp_dir(Path::new("data/host.db")),
            Path::new("data").join("tmp").join("release_push")
        );
    }

    #[test]
    fn validate_rejects_bad_values_when_enabled_and_skips_when_disabled() {
        let base = ReleasePushConfig {
            enabled: true,
            ..Default::default()
        };
        let bad = [
            ReleasePushConfig {
                repo: "no-slash".to_owned(),
                ..base.clone()
            },
            ReleasePushConfig {
                repo: "a/b/c".to_owned(),
                ..base.clone()
            },
            ReleasePushConfig {
                target_group_openids: vec!["../x".to_owned()],
                ..base.clone()
            },
            ReleasePushConfig {
                test_group_openid: Some("A B".to_owned()),
                ..base.clone()
            },
            ReleasePushConfig {
                max_file_bytes: MAX_RELEASE_PUSH_FILE_BYTES + 1,
                ..base.clone()
            },
            ReleasePushConfig {
                poll_interval_secs: 10,
                ..base
            },
        ];
        for cfg in bad {
            assert!(cfg.validate().is_err(), "{cfg:?}");
        }

        // 模块关闭时即使环境变量有坏的 TARGET_GROUP_OPENIDS 也不阻断宿主启动。
        let disabled = HostConfig::load_from_toml_with_env(
            r#"
                [[bots]]
                id = "main"
                app_id = "10001"
                app_secret = "s"
            "#,
            |k| (k == "TARGET_GROUP_OPENIDS").then(|| "bad/group".to_owned()),
        )
        .unwrap();
        assert!(!disabled.release_push.enabled);
        assert!(disabled.release_push.target_group_openids.is_empty());
    }

    #[test]
    fn env_overrides_plain_and_namespaced() {
        let env = |k: &str| match k {
            "TARGET_GROUP_OPENIDS" => Some("AAA, BBB".to_owned()),
            "TEST_GROUP_OPENID" => Some("TEST1".to_owned()),
            "HX_QQBOT__RELEASE_PUSH__ENABLED" => Some("true".to_owned()),
            "HX_QQBOT__RELEASE_PUSH__POLL_INTERVAL_SECS" => Some("0".to_owned()),
            _ => None,
        };
        let toml = r#"
            [[bots]]
            id = "main"
            app_id = "10001"
            app_secret = "s"

            [release_push]
            zip_fallback = false
        "#;
        let cfg = HostConfig::load_from_toml_with_env(toml, env).unwrap();
        let rp = cfg.release_push;
        assert!(rp.enabled && !rp.zip_fallback);
        assert_eq!(rp.target_group_openids, vec!["AAA", "BBB"]);
        assert_eq!(rp.test_group_openid.as_deref(), Some("TEST1"));
        assert_eq!(rp.poll_interval_secs, 0);

        let unknown = HostConfig::load_from_toml_with_env("[release_push]\nfoo = 1\n", |_| None);
        assert!(unknown.is_err());
    }
}
