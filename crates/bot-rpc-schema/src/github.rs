//! GitHub 身份代理 RPC 模型。
//!
//! **安全不变量**：本模块所有结构体与枚举严禁包含任何 OAuth `access_token`、`refresh_token`、
//! installation token 或私钥字段。所有 GitHub 凭据仅存于宿主加密库内，Sidecar 只能通过
//! [`GithubUserAction`] 发起受控代理调用。

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::manifest::Capability;

pub use crate::github_verify::{
    DEFAULT_VERIFY_PUBLIC_REPOS_MIN, DEFAULT_VERIFY_RECENT_ACTIVITY_MIN,
    DEFAULT_VERIFY_RECENT_DAYS, GithubVerifyConfirmParams, GithubVerifyRecord,
    GithubVerifyRepoMatch, GithubVerifyRepoMutateParams, GithubVerifyRepoMutateResult,
    GithubVerifyReposListParams, GithubVerifyReposListResult, GithubVerifyStartParams,
    GithubVerifyStartResult, GithubVerifyStatusParams, GithubVerifyStatusResult, VerifyPassReason,
};

/// Pull Request Review 提交类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PrReviewEvent {
    Approve,
    RequestChanges,
    Comment,
}

/// Pull Request 合并方式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeMethod {
    #[default]
    Merge,
    Squash,
    Rebase,
}

/// Sidecar 请求宿主以已绑定用户身份执行的受控 GitHub 动作（严禁携带任何 token）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum GithubUserAction {
    GetViewer,
    ListRepos {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        page: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        per_page: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        visibility: Option<String>,
    },
    GetPullRequest {
        owner: String,
        repo: String,
        number: u64,
    },
    GetIssue {
        owner: String,
        repo: String,
        number: u64,
    },
    CreateIssueComment {
        owner: String,
        repo: String,
        number: u64,
        body: String,
    },
    ReplyReviewComment {
        owner: String,
        repo: String,
        pull_number: u64,
        comment_id: u64,
        body: String,
    },
    AddLabels {
        owner: String,
        repo: String,
        number: u64,
        labels: Vec<String>,
    },
    RemoveLabel {
        owner: String,
        repo: String,
        number: u64,
        name: String,
    },
    SubmitPrReview {
        owner: String,
        repo: String,
        number: u64,
        event: PrReviewEvent,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        body: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit_id: Option<String>,
    },
    /// 高危操作：需二次确认。
    MergePullRequest {
        owner: String,
        repo: String,
        number: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit_title: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        commit_message: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        merge_method: Option<MergeMethod>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sha: Option<String>,
    },
    /// 高危操作：需二次确认。
    CloseIssue {
        owner: String,
        repo: String,
        number: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state_reason: Option<String>,
    },
    /// 高危操作：需二次确认。
    ClosePullRequest {
        owner: String,
        repo: String,
        number: u64,
    },
}

impl GithubUserAction {
    /// 判断是否属于不可逆/高影响动作（宿主须校验二次确认凭据，否则返回 `-32014`）。
    #[must_use]
    pub const fn is_high_risk(&self) -> bool {
        matches!(
            self,
            Self::MergePullRequest { .. } | Self::CloseIssue { .. } | Self::ClosePullRequest { .. }
        )
    }

    /// 判断是否属于写操作。
    #[must_use]
    pub const fn is_write(&self) -> bool {
        !matches!(
            self,
            Self::GetViewer
                | Self::ListRepos { .. }
                | Self::GetPullRequest { .. }
                | Self::GetIssue { .. }
        )
    }

    /// 返回执行该动作所需的最小 [`Capability`]。
    #[must_use]
    pub const fn required_capability(&self) -> Capability {
        if self.is_write() {
            Capability::GithubWriteAsUser
        } else {
            Capability::GithubRead
        }
    }
}

/// `github.binding_status` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubBindingStatusParams {
    pub bot_id: String,
    pub qq_openid: String,
}

/// `github.binding_status` 响应（仅返回公开展示信息，绝不返回 token）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubBindingStatusResult {
    pub bound: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_login: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github_user_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_at: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
}

/// `github.start_bind` 请求：发起 GitHub OAuth 绑定会话。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubStartBindParams {
    pub bot_id: String,
    pub qq_openid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_hint: Option<String>,
}

/// `github.start_bind` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubStartBindResult {
    pub authorize_url: String,
    pub expires_at: String,
    /// 若采用防会话固定短码确认流，指示用户需在 QQ 回填的一次性确认说明。
    #[serde(default)]
    pub requires_confirm_code: bool,
}

/// `github.confirm_code` 请求：用户在 QQ 内回填网页展示的一次性确认码完成绑定。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubConfirmCodeParams {
    pub bot_id: String,
    pub qq_openid: String,
    pub code: String,
}

/// `github.confirm_code` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubConfirmCodeResult {
    pub bound: bool,
    pub github_login: String,
    pub github_user_id: u64,
}

/// `github.unbind` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubUnbindParams {
    pub bot_id: String,
    pub qq_openid: String,
}

/// `github.unbind` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubUnbindResult {
    pub unbound: bool,
}

/// `github.as_user_action` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GithubAsUserActionParams {
    pub bot_id: String,
    pub qq_openid: String,
    pub action: GithubUserAction,
    /// 高危动作的二次确认短码或审批 ID（由宿主或用户按钮确认生成）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_id: Option<String>,
}

/// `github.as_user_action` 响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GithubAsUserActionResult {
    pub status: u16,
    pub data: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_login: Option<String>,
}

/// `github.installation_request` 请求：通过宿主持有的 GitHub App Installation 只读查询仓库数据。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GithubInstallationRequestParams {
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// HTTP 方法（宿主策略默认仅允许只读 `GET`，写操作按策略拒绝）。
    pub method: String,
    /// GitHub REST API 相对路径（必须以 `/` 开头，如 `/repos/owner/repo/pulls`）。
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<Vec<(String, String)>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

/// `github.installation_request` 响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GithubInstallationRequestResult {
    pub status: u16,
    pub data: Value,
}
