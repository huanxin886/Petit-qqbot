//! 「只收发版」目标过滤：指定的群只接收 Release 通知，PR / Issue / 评论 / 推送 / CI 一律不投。
//!
//! 为什么放在投递口而不是订阅表：`/gh watch` 随时可能在该群重新建订阅，
//! 订阅上的 `events` 过滤挡不住；这里按目标群做硬过滤，改订阅、换实例都不会漏推。
//! 群列表由 `plugin.toml` 的 `env_allowlist` 转发环境变量提供，见 [`RELEASE_ONLY_GROUPS_ENV`]。

use std::collections::HashSet;
use std::fmt;

use qq_official_types::MessageTarget;
use tracing::info;

/// 环境变量名：逗号或空白分隔的群 openid 列表（命中列表的群只接收 release）。
pub const RELEASE_ONLY_GROUPS_ENV: &str = "GH_RELEASE_ONLY_GROUPS";
/// 唯一允许投递给「只收发版」目标的事件类型。
const RELEASE_EVENT: &str = "release";

/// 只收发版的目标群集合（克隆后共享只读，判空即全部放行）。
#[derive(Clone, Default)]
pub struct ReleaseOnlyTargets {
    groups: HashSet<String>,
}

impl ReleaseOnlyTargets {
    /// 从进程环境读取（未配置时为空集合，即不做任何过滤）。
    #[must_use]
    pub fn from_env() -> Self {
        let parsed = Self::parse(&std::env::var(RELEASE_ONLY_GROUPS_ENV).unwrap_or_default());
        if !parsed.is_empty() {
            info!(
                count = parsed.groups.len(),
                groups = %parsed,
                "release-only targets loaded"
            );
        }
        parsed
    }

    /// 解析逗号/空白分隔的列表；去重且忽略空项。
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        Self {
            groups: raw
                .split(|c: char| c == ',' || c.is_whitespace())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// `target` 是否允许接收 `event_type`。
    ///
    /// 只对群聊生效：命中列表的群除 `release` 外一律拦截；未配置时全部放行。
    #[must_use]
    pub fn allows(&self, target: &MessageTarget, event_type: &str) -> bool {
        if self.groups.is_empty() || event_type.eq_ignore_ascii_case(RELEASE_EVENT) {
            return true;
        }
        match target {
            MessageTarget::Group { group_openid } => !self.groups.contains(group_openid),
            _ => true,
        }
    }
}

impl fmt::Display for ReleaseOnlyTargets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut groups: Vec<&str> = self.groups.iter().map(String::as_str).collect();
        groups.sort_unstable();
        write!(f, "{}", groups.join(","))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMMUNITY: &str = "00000000000000000000000000000001";
    const TEST_GROUP: &str = "00000000000000000000000000000002";

    #[test]
    fn parse_accepts_commas_whitespace_and_duplicates() {
        let parsed = ReleaseOnlyTargets::parse(&format!(
            " {COMMUNITY} , {TEST_GROUP}\n{COMMUNITY} ,, "
        ));
        assert_eq!(parsed.groups.len(), 2);
        assert!(parsed.groups.contains(COMMUNITY));
        assert!(parsed.groups.contains(TEST_GROUP));
        assert!(ReleaseOnlyTargets::parse("").is_empty());
        assert!(ReleaseOnlyTargets::parse(" , \n ").is_empty());
    }

    #[test]
    fn release_only_group_blocks_everything_but_release() {
        let filter = ReleaseOnlyTargets::parse(COMMUNITY);
        let community = MessageTarget::group(COMMUNITY);
        assert!(filter.allows(&community, "release"));
        assert!(filter.allows(&community, "Release"));
        for event in [
            "push",
            "pull_request",
            "issues",
            "issue_comment",
            "pull_request_review",
            "pull_request_review_comment",
            "workflow_run",
            "create",
        ] {
            assert!(!filter.allows(&community, event), "{event} should be blocked");
        }
    }

    #[test]
    fn other_targets_and_empty_config_are_unaffected() {
        let filter = ReleaseOnlyTargets::parse(COMMUNITY);
        assert!(filter.allows(&MessageTarget::group(TEST_GROUP), "push"));
        assert!(filter.allows(&MessageTarget::c2c("OPENID_1"), "push"));

        let empty = ReleaseOnlyTargets::default();
        assert!(empty.is_empty());
        assert!(empty.allows(&MessageTarget::group(COMMUNITY), "push"));
    }
}
