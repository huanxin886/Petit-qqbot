//! `Hx-qqbot` 宿主与多语言 Sidecar 插件共享的 JSON-RPC 2.0 协议契约、`plugin.toml` 清单、
//! 能力白名单与事件信封模型。

#![forbid(unsafe_code)]

pub mod envelope;
pub mod frame;
pub mod github;
pub mod github_verify;
pub mod manifest;
pub mod methods;
pub mod protocol;

/// 当前 Sidecar JSON-RPC 协议版本。
pub const PROTOCOL_VERSION: &str = "1.0";
/// JSON-RPC 协议标识常量。
pub const JSONRPC_VERSION: &str = "2.0";

/// 宿主拉起 Sidecar 子进程时统一注入的环境变量名。
pub mod env_keys {
    /// 插件唯一 ID（与 `plugin.toml` 中的 `id` 一致）。
    pub const BOT_PLUGIN_ID: &str = "BOT_PLUGIN_ID";
    /// 宿主本地双向 WebSocket JSON-RPC 地址（如 `ws://127.0.0.1:18790/internal/rpc`）。
    pub const BOT_RPC_WS_URL: &str = "BOT_RPC_WS_URL";
    /// 宿主本地二进制富媒体上传端点（HTTP POST + Bearer Token）。
    pub const BOT_MEDIA_HTTP_URL: &str = "BOT_MEDIA_HTTP_URL";
    /// 宿主为本次运行实例签发的短期随机 Bearer 鉴权令牌。
    pub const BOT_PLUGIN_TOKEN: &str = "BOT_PLUGIN_TOKEN";
    /// 分配给该插件的持久化数据目录绝对路径。
    pub const BOT_PLUGIN_DATA_DIR: &str = "BOT_PLUGIN_DATA_DIR";
    /// 分配给该插件的临时文件目录绝对路径。
    pub const BOT_PLUGIN_TMP_DIR: &str = "BOT_PLUGIN_TMP_DIR";
}

pub use envelope::EventEnvelope;
pub use frame::{RpcError, RpcFrame, RpcId, RpcRequest, RpcResponse, error_codes};
pub use github::{
    GithubAsUserActionParams, GithubAsUserActionResult, GithubBindingStatusParams,
    GithubBindingStatusResult, GithubConfirmCodeParams, GithubConfirmCodeResult,
    GithubInstallationRequestParams, GithubInstallationRequestResult, GithubStartBindParams,
    GithubStartBindResult, GithubUnbindParams, GithubUnbindResult, GithubUserAction, MergeMethod,
    PrReviewEvent,
};
pub use github_verify::{
    DEFAULT_VERIFY_PUBLIC_REPOS_MIN, DEFAULT_VERIFY_RECENT_ACTIVITY_MIN,
    DEFAULT_VERIFY_RECENT_DAYS, GithubVerifyConfirmParams, GithubVerifyRecord,
    GithubVerifyRepoMatch, GithubVerifyRepoMutateParams, GithubVerifyRepoMutateResult,
    GithubVerifyReposListParams, GithubVerifyReposListResult, GithubVerifyStartParams,
    GithubVerifyStartResult, GithubVerifyStatusParams, GithubVerifyStatusResult, VerifyPassReason,
};
pub use manifest::{
    Capability, HttpMountConfig, ManifestError, PluginLimits, PluginManifest, RestartMode,
    RestartPolicy, is_valid_plugin_id,
};
pub use protocol::{
    CommandRoute, CommandSubroute, CronRegistration, CronTriggerParams, CronTriggerResult,
    DispatchOutcome, ErrorReportParams, ErrorReportResult, EventDispatchParams,
    EventDispatchResult, EventGuardParams, EventGuardResult, GuardAction, GuardRegistration,
    HostShutdownParams, HostShutdownResult, HttpForwardParams, HttpForwardResult, InboxDrainParams,
    InboxDrainResult, InboxItem, InboxListParams, InboxListResult, InteractionRoute,
    KvDeleteParams, KvDeleteResult, KvEntry, KvGetParams, KvGetResult, KvListParams, KvListResult,
    KvSetParams, KvSetResult, MediaPublicUrlParams, MediaPublicUrlResult, MediaRegisterFileParams,
    MediaRegisterFileResult, MessageBody, ModerateAction, ObserverRegistration, PermissionLevel,
    PluginHeartbeatParams, PluginHeartbeatResult, PluginHelloParams, PluginHelloResult,
    PluginRegisterParams, PluginRegisterResult, QqInteractionAckParams, QqInteractionAckResult,
    QqModerateParams, QqModerateResult, QqRecallParams, QqRecallResult, QqSendParams, QqSendResult,
    RouteScope, SessionAcquireParams, SessionAcquireResult, SessionReleaseParams,
    SessionReleaseResult, WebhookGithubParams, WebhookGithubResult,
};
