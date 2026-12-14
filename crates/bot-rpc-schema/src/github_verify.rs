//! 面向外部用户的「只读 GitHub 身份与活跃度校验」独立 RPC 模型。
//!
//! 与主读写 GitHub App 身份代理彻底隔离：本模块所有类型均**严禁**包含任何
//! OAuth `access_token`、`refresh_token` 或私钥字段，仅传递公开统计与通过判定结果。

use serde::{Deserialize, Serialize};

/// 路径 A（活跃开发者）默认最少公开仓库数。
pub const DEFAULT_VERIFY_PUBLIC_REPOS_MIN: u32 = 1;
/// 路径 A（活跃开发者）默认活跃度统计时间窗（天）。
pub const DEFAULT_VERIFY_RECENT_DAYS: u32 = 14;
/// 路径 A（活跃开发者）默认近 N 天 PR + Issue 合计最少次数（即 `> 1`）。
pub const DEFAULT_VERIFY_RECENT_ACTIVITY_MIN: u32 = 2;

/// 只读 GitHub 校验通过路径枚举。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyPassReason {
    /// 仅满足路径 A（公开仓数量与近期 PR/Issue 活跃度达标）。
    ActiveDeveloper,
    /// 仅满足路径 B（命中至少一个绑定仓库的 Star / PR / Issue）。
    BoundRepoContributor,
    /// 同时满足路径 A 与路径 B。
    Both,
    /// 两条路径均未满足。
    #[default]
    None,
}

impl VerifyPassReason {
    /// 根据路径 A / 路径 B 布尔结果计算归一化原因。
    #[must_use]
    pub const fn from_paths(path_a_passed: bool, path_b_passed: bool) -> Self {
        match (path_a_passed, path_b_passed) {
            (true, true) => Self::Both,
            (true, false) => Self::ActiveDeveloper,
            (false, true) => Self::BoundRepoContributor,
            (false, false) => Self::None,
        }
    }

    /// 是否通过校验。
    #[must_use]
    pub const fn is_passed(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// `github.verify_start` 请求：发起只读身份与活跃度校验 OAuth 会话。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyStartParams {
    pub bot_id: String,
    pub qq_openid: String,
    /// 仅 C2C 私聊传 `"c2c"`；群聊、频道与频道私信一律传 `"group"` 强制走 6 位短码防抢绑。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_hint: Option<String>,
    /// 可选会话作用域键（供群聊短码隔离与审计记录）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope_id: Option<String>,
    /// 可选附加待检仓库列表；留空时由宿主合并 `bot.toml` 静态配置与动态白名单表。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub target_repos: Vec<String>,
}

/// `github.verify_start` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyStartResult {
    /// 校验通道模式标识（如 `"direct"` / `"short_code"`）。
    pub mode: String,
    pub authorize_url: String,
    pub expires_at: String,
    #[serde(default)]
    pub require_short_code: bool,
    #[serde(default)]
    pub target_repos_count: usize,
}

/// `github.verify_confirm` 请求：回填 6 位一次性短码完成只读校验归属确认。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyConfirmParams {
    pub bot_id: String,
    pub qq_openid: String,
    pub code: String,
}

/// 路径 B 单个绑定仓库的命中明细。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyRepoMatch {
    pub repo: String,
    #[serde(default)]
    pub starred: bool,
    #[serde(default)]
    pub pr_count: u32,
    #[serde(default)]
    pub issue_count: u32,
}

impl GithubVerifyRepoMatch {
    /// 满足 `starred || pr_count >= 1 || issue_count >= 1` 即视为命中路径 B。
    #[must_use]
    pub const fn is_matched(&self) -> bool {
        self.starred || self.pr_count >= 1 || self.issue_count >= 1
    }
}

/// 只读 GitHub 校验完整结果记录（同时作为 `github.verify_confirm` 响应体，绝不含 token）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyRecord {
    pub bot_id: String,
    pub qq_openid: String,
    pub github_id: u64,
    pub github_login: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    pub public_repos: u32,
    pub recent_days: u32,
    pub recent_pr_count: u32,
    pub recent_issue_count: u32,
    pub path_a_passed: bool,
    pub path_b_passed: bool,
    pub passed: bool,
    pub pass_reason: VerifyPassReason,
    #[serde(default)]
    pub checked_repos: Vec<String>,
    #[serde(default)]
    pub matched_repos: Vec<GithubVerifyRepoMatch>,
    pub verified_at: String,
}

impl GithubVerifyRecord {
    /// 按统一规则计算 `(path_a_passed, path_b_passed, passed, pass_reason)`。
    ///
    /// - 路径 A：`public_repos >= public_repos_min` 且 `recent_pr_count + recent_issue_count >= recent_activity_min`
    /// - 路径 B：`matched_repos` 中存在任一项满足 `starred || pr_count >= 1 || issue_count >= 1`
    #[must_use]
    pub fn evaluate_paths(
        public_repos: u32,
        recent_pr_count: u32,
        recent_issue_count: u32,
        matched_repos: &[GithubVerifyRepoMatch],
        public_repos_min: u32,
        recent_activity_min: u32,
    ) -> (bool, bool, bool, VerifyPassReason) {
        let activity = recent_pr_count.saturating_add(recent_issue_count);
        let path_a = public_repos >= public_repos_min && activity >= recent_activity_min;
        let path_b = matched_repos.iter().any(GithubVerifyRepoMatch::is_matched);
        let reason = VerifyPassReason::from_paths(path_a, path_b);
        (path_a, path_b, reason.is_passed(), reason)
    }
}

/// `github.verify_status` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyStatusParams {
    pub bot_id: String,
    pub qq_openid: String,
}

/// `github.verify_status` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyStatusResult {
    pub verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<GithubVerifyRecord>,
}

/// `github.verify_repos_list` 空参数占位（序列化为 `{}`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyReposListParams {}

/// `github.verify_repos_list` 响应。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyReposListResult {
    #[serde(default)]
    pub static_repos: Vec<String>,
    #[serde(default)]
    pub dynamic_repos: Vec<String>,
    #[serde(default)]
    pub effective_repos: Vec<String>,
}

/// `github.verify_repos_add` / `github.verify_repos_remove` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyRepoMutateParams {
    pub repo: String,
    /// 来源标记：`"manual"` | `"subscription"`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// 逻辑 Bot ID（宿主强制据此与 `added_by` 联合校验管理员 RBAC 权限）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub added_by: Option<String>,
}

/// `github.verify_repos_add` / `github.verify_repos_remove` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubVerifyRepoMutateResult {
    pub changed: bool,
    #[serde(default)]
    pub effective_repos: Vec<String>,
}
