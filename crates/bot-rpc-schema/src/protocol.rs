//! 全部 JSON-RPC 2.0 方法的强类型 Params / Result 定义。

use std::collections::BTreeMap;

use qq_official_types::{
    CardSpec, FileType, InteractionAckCode, JoinRequestDecision, KeyboardPayload, MarkdownPayload,
    MessageTarget, RenderMode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::envelope::EventEnvelope;
use crate::manifest::Capability;

// ============================================================================
// 生命周期与注册（Sidecar → Host）
// ============================================================================

/// `plugin.hello` 请求：WS 建连后的首个握手帧。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginHelloParams {
    pub plugin_id: String,
    pub token: String,
    pub protocol_version: String,
    pub sdk_name: String,
    pub sdk_version: String,
    pub plugin_version: String,
}

/// `plugin.hello` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginHelloResult {
    pub host_version: String,
    pub protocol_version: String,
    pub granted_capabilities: Vec<Capability>,
    pub heartbeat_interval_ms: u64,
    pub bot_ids: Vec<String>,
}

/// 指令/路由生效的场景范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteScope {
    Group,
    C2c,
    Guild,
    DirectMessage,
}

const fn is_false_flag(value: &bool) -> bool {
    !*value
}

/// 四级 RBAC 权限等级（按升序排列：`User < Trusted < Admin < SuperAdmin`）。
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum PermissionLevel {
    /// 普通成员（默认）。
    #[default]
    User = 0,
    /// 受信任成员（进阶用户）。
    Trusted = 1,
    /// 管理员。
    Admin = 2,
    /// 超级管理员。
    SuperAdmin = 3,
}

impl PermissionLevel {
    /// 返回稳定协议 `snake_case` 字符串表示。
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Trusted => "trusted",
            Self::Admin => "admin",
            Self::SuperAdmin => "super_admin",
        }
    }

    /// 返回面向 QQ 用户的简体中文名称。
    #[must_use]
    pub const fn display_zh(&self) -> &'static str {
        match self {
            Self::User => "普通成员",
            Self::Trusted => "受信任成员",
            Self::Admin => "管理员",
            Self::SuperAdmin => "超级管理员",
        }
    }

    /// 宽松解析权限等级（支持中英文别名及数字 `0`..`3`，忽略首尾空白与英文大小写）。
    #[must_use]
    pub fn from_str_loose(input: &str) -> Option<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return None;
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "user" | "普通" | "普通成员" | "0" => Some(Self::User),
            "trusted" | "受信任" | "受信任成员" | "进阶" | "1" => Some(Self::Trusted),
            "admin" | "管理员" | "2" => Some(Self::Admin),
            "super_admin" | "superadmin" | "super-admin" | "超管" | "超级管理员" | "3" => {
                Some(Self::SuperAdmin)
            }
            _ => None,
        }
    }

    /// 是否具备管理员及以上权限（`Admin` 或 `SuperAdmin`）。
    #[must_use]
    pub const fn is_admin(&self) -> bool {
        matches!(self, Self::Admin | Self::SuperAdmin)
    }

    /// 返回数值等级（`0`..=`3`）。
    #[must_use]
    pub const fn numeric(&self) -> u8 {
        *self as u8
    }
}

impl std::fmt::Display for PermissionLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 复合指令的子命令元数据（供宿主 `/help` 按权限动态分组展示）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSubroute {
    /// 子命令展示名（含简明参数提示，如 `"verify-confirm <短码>"`）。
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// 为 `true` 时仅管理员在 `/help` 可见（执行鉴权由宿主与插件双重强制；保留用于兼容旧组件）。
    #[serde(default, skip_serializing_if = "is_false_flag")]
    pub admin_only: bool,
    /// 可选最低权限等级（优先于 `admin_only`，缺省时按 `admin_only` 回退）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_level: Option<PermissionLevel>,
}

impl CommandSubroute {
    /// 构造带显式最低权限等级的子命令元数据，并同步 `admin_only` 以兼容旧组件。
    #[must_use]
    pub fn with_min_level(
        name: impl Into<String>,
        description: impl Into<String>,
        min_level: PermissionLevel,
    ) -> Self {
        Self {
            name: name.into(),
            description: description.into(),
            admin_only: min_level.is_admin(),
            min_level: Some(min_level),
        }
    }

    /// 计算生效的最低权限等级：若 `min_level` 有值则取之，否则 `admin_only` 为真取 `Admin`，否则取 `User`。
    #[must_use]
    pub const fn effective_min_level(&self) -> PermissionLevel {
        if let Some(level) = self.min_level {
            level
        } else if self.admin_only {
            PermissionLevel::Admin
        } else {
            PermissionLevel::User
        }
    }
}

/// 文本指令路由声明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandRoute {
    /// 主指令名（含或不含 `/` 前缀，如 `"/gh"` 或 `"ping"`）。
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub description: String,
    /// 为空表示全场景生效。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<RouteScope>,
    /// 优先级（数值越小越优先，默认 `100`）。
    #[serde(default = "default_priority")]
    pub priority: i32,
    /// 为 `true` 时仅管理员可见且可执行（宿主分发前自动拦截非管理员并从 `/help` 隐藏；保留用于兼容旧组件）。
    #[serde(default, skip_serializing_if = "is_false_flag")]
    pub admin_only: bool,
    /// 可选最低权限等级（优先于 `admin_only`，缺省时按 `admin_only` 回退）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_level: Option<PermissionLevel>,
    /// 可选参数用法提示（如 `"[dark|light]"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    /// 可选 `/help` 菜单分组名（如 `"娱乐与工具"` / `"系统运维"`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// 可选子命令元数据列表（供 `/help` 按调用者权限展开展示）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subcommands: Vec<CommandSubroute>,
}

impl CommandRoute {
    /// 计算生效的最低权限等级：若 `min_level` 有值则取之，否则 `admin_only` 为真取 `Admin`，否则取 `User`。
    #[must_use]
    pub const fn effective_min_level(&self) -> PermissionLevel {
        if let Some(level) = self.min_level {
            level
        } else if self.admin_only {
            PermissionLevel::Admin
        } else {
            PermissionLevel::User
        }
    }
}

/// Inline Keyboard 按钮互动回调前缀路由声明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionRoute {
    /// 匹配 `button_data` 的前缀（如 `"gh:"`）。
    pub prefix: String,
    #[serde(default)]
    pub description: String,
}

/// 前置守卫声明（可在普通路由分发前拦截或放行事件，如反垃圾/鉴权/会话拦截）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardRegistration {
    pub id: String,
    /// 订阅的 QQ 事件类型名列表；为空表示全部事件。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_types: Vec<String>,
    #[serde(default = "default_priority")]
    pub priority: i32,
}

/// 只读旁路观察者声明（不互斥消费事件，如审计/统计）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObserverRegistration {
    pub id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_types: Vec<String>,
}

/// 定时任务声明（需 `cron:register` 能力）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronRegistration {
    pub id: String,
    /// 标准 5 段 cron 表达式（如 `"*/10 * * * *"`）。
    pub schedule: String,
    #[serde(default)]
    pub description: String,
}

/// `plugin.register` 请求：一次性上报插件的所有路由、守卫、定时任务与 webhook 订阅。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRegisterParams {
    #[serde(default)]
    pub commands: Vec<CommandRoute>,
    #[serde(default)]
    pub interactions: Vec<InteractionRoute>,
    #[serde(default)]
    pub guards: Vec<GuardRegistration>,
    #[serde(default)]
    pub observers: Vec<ObserverRegistration>,
    /// 是否注册为未命中指令时的兜底处理器。
    #[serde(default)]
    pub fallback: bool,
    #[serde(default)]
    pub crons: Vec<CronRegistration>,
    /// 订阅的 GitHub Webhook 事件名（如 `["pull_request", "issues", "push"]`）。
    #[serde(default)]
    pub github_webhook_events: Vec<String>,
    /// 是否处理挂载的 HTTP 转发请求。
    #[serde(default)]
    pub http_enabled: bool,
}

/// `plugin.register` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRegisterResult {
    pub registered: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// `plugin.heartbeat` 请求。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginHeartbeatParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_flight: Option<u32>,
}

/// `plugin.heartbeat` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginHeartbeatResult {
    pub host_time_unix_ms: i64,
}

// ============================================================================
// QQ 消息与群管（Sidecar → Host）
// ============================================================================

/// 统一消息内容体（支持纯文本、大厂风 `CardSpec`、已上传富媒体与原生 Markdown）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum MessageBody {
    Text(String),
    Card(CardSpec),
    Media {
        media_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caption: Option<String>,
    },
    RawMarkdown {
        markdown: MarkdownPayload,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keyboard: Option<KeyboardPayload>,
    },
}

/// `qq.send` 请求。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QqSendParams {
    pub bot_id: String,
    pub target: MessageTarget,
    pub body: MessageBody,
    /// `Card` 类型的渲染降级模式（默认 `Auto`）。
    #[serde(default)]
    pub render_mode: RenderMode,
    /// 被动回复关联的 `msg_id`（与 `event_id` 至少填一项视为被动消息）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_msg_id: Option<String>,
    /// 被动回复关联的 `event_id`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_event_id: Option<String>,
    /// 是否为主动推送（`true` 时校验 `qq:send_proactive` 能力并计入主动配额）。
    #[serde(default)]
    pub proactive: bool,
    /// 主动配额耗尽时是否允许宿主自动转存到待读收件箱（`inbox`）。
    #[serde(default)]
    pub enqueue_on_quota_exceeded: bool,
    /// 可选幂等键，防止 Sidecar 重试产生重复消息。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
}

/// `qq.send` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QqSendResult {
    /// 已发送成功时的 QQ `message_id`；若转入待读收件箱则为 `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    /// 实际采用的渲染模式（如从 `NativeMarkdown` 降级为 `PlainText`）。
    pub rendered_mode: RenderMode,
    /// 是否因主动配额不足而转入了待读收件箱。
    #[serde(default)]
    pub queued_to_inbox: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox_item_id: Option<String>,
}

/// `qq.interaction_ack` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QqInteractionAckParams {
    pub bot_id: String,
    pub interaction_id: String,
    pub code: InteractionAckCode,
}

/// `qq.interaction_ack` 响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QqInteractionAckResult {
    pub ack: bool,
}

/// `qq.recall` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QqRecallParams {
    pub bot_id: String,
    pub target: MessageTarget,
    pub message_id: String,
    /// 仅频道撤回生效：是否隐藏撤回小灰条。
    #[serde(default)]
    pub hide_tip: bool,
}

/// `qq.recall` 响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QqRecallResult {
    pub recalled: bool,
}

/// `qq.moderate` 支持的群/频道管理动作。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ModerateAction {
    MuteGroupMember {
        group_openid: String,
        member_openid: String,
        mute_seconds: u64,
    },
    MuteGroupAll {
        group_openid: String,
        mute: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mute_seconds: Option<u64>,
    },
    HandleGroupJoinRequest {
        group_openid: String,
        request_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        user_openid: Option<String>,
        decision: JoinRequestDecision,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    MuteGuildMember {
        guild_id: String,
        user_id: String,
        mute_seconds: u64,
    },
    MuteGuildAll {
        guild_id: String,
        mute_seconds: u64,
    },
}

/// `qq.moderate` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QqModerateParams {
    pub bot_id: String,
    pub action: ModerateAction,
}

/// `qq.moderate` 响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QqModerateResult {
    pub ok: bool,
}

// ============================================================================
// 富媒体、KV 存储、会话锁与待读收件箱（Sidecar → Host）
// ============================================================================

/// `media.register_file` 请求（登记位于 `BOT_PLUGIN_DATA_DIR` / `BOT_PLUGIN_TMP_DIR` 下的本地文件）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaRegisterFileParams {
    pub path: String,
    pub file_type: FileType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// `media.register_file` 与 HTTP `POST BOT_MEDIA_HTTP_URL` 共用的响应结构。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaRegisterFileResult {
    pub media_id: String,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `media.public_url` 请求：为已上传媒体签发短期公网访问 URL（供 Markdown 图片使用）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPublicUrlParams {
    pub media_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// `media.public_url` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaPublicUrlResult {
    pub url: String,
    pub expires_at: String,
}

/// `kv.get` 请求（自动按 `plugin_id` 隔离命名空间）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvGetParams {
    pub key: String,
}

/// `kv.get` 响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvGetResult {
    pub found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `kv.set` 请求。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvSetParams {
    pub key: String,
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

/// `kv.set` 响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvSetResult {
    pub ok: bool,
}

/// `kv.delete` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvDeleteParams {
    pub key: String,
}

/// `kv.delete` 响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvDeleteResult {
    pub deleted: bool,
}

/// `kv.list` 请求。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvListParams {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
}

/// `kv.list` 单条记录摘要。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvEntry {
    pub key: String,
    pub value: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `kv.list` 响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KvListResult {
    pub entries: Vec<KvEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

/// `session.acquire` 请求：获取多轮对话独占会话锁。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAcquireParams {
    pub session_key: String,
    pub ttl_seconds: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<Value>,
}

/// `session.acquire` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAcquireResult {
    pub acquired: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_plugin_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// `session.release` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReleaseParams {
    pub session_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
}

/// `session.release` 响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionReleaseResult {
    pub released: bool,
}

/// 待读收件箱条目（当主动消息配额不足时缓存，待用户发消息触发被动回复窗口时拉取）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: String,
    pub bot_id: String,
    pub target: MessageTarget,
    pub plugin_id: String,
    pub body: MessageBody,
    pub created_at: String,
}

/// `inbox.list` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxListParams {
    pub bot_id: String,
    pub target: MessageTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// `inbox.list` 响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxListResult {
    pub items: Vec<InboxItem>,
    pub total: u64,
}

/// `inbox.drain` 请求（原子读取并出队）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxDrainParams {
    pub bot_id: String,
    pub target: MessageTarget,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// `inbox.drain` 响应。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InboxDrainResult {
    pub items: Vec<InboxItem>,
    pub remaining: u64,
}

/// `error.report` 请求：插件向宿主上报命令执行异常并按需向用户下发报错收集卡片。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReportParams {
    pub bot_id: String,
    pub command: String,
    #[serde(default = "default_error_code")]
    pub error_code: String,
    pub error_summary: String,
    #[serde(default)]
    pub error_detail: String,
    #[serde(default)]
    pub actor_openid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_target: Option<MessageTarget>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_msg_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_event_id: Option<String>,
    #[serde(default = "default_true_flag")]
    pub send_card: bool,
}

/// `error.report` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReportResult {
    pub incident_id: String,
    pub consent_status: String,
    pub card_sent: bool,
    /// 当前工单是否允许由当前用户点击「同意/拒绝上报」（匿名收集或已决工单恒为 `false`）。
    #[serde(default)]
    pub consent_allowed: bool,
    /// 宿主权威判定的降级诊断等级（`user` / `trusted` / `admin` / `super_admin`），防止 Sidecar 信任过期的信封等级。
    #[serde(default = "default_diagnostic_level")]
    pub diagnostic_level: String,
}

fn default_diagnostic_level() -> String {
    "user".to_owned()
}

// ============================================================================
// 宿主下行调度（Host → Sidecar）
// ============================================================================

/// 守卫判定动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardAction {
    /// 放行，继续后续守卫与路由。
    Allow,
    /// 拦截并终止后续路由分发。
    Block,
}

/// `event.guard` 请求。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventGuardParams {
    pub guard_id: String,
    pub envelope: EventEnvelope,
}

/// `event.guard` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventGuardResult {
    pub action: GuardAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 命中的分发类型标签。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DispatchOutcome {
    Handled,
    Ignored,
}

/// `event.dispatch` 请求。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventDispatchParams {
    /// 命中的路由类别：`"command"` / `"interaction"` / `"fallback"` / `"observer"` / `"session"`。
    pub route_kind: String,
    /// 具体路由标识（指令名、互动前缀、观察者 ID 或会话键）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_key: Option<String>,
    /// 当 `route_kind == "command"` 时由宿主剥离指令前缀后的剩余参数文本。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_args: Option<String>,
    pub envelope: EventEnvelope,
}

/// `event.dispatch` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventDispatchResult {
    pub outcome: DispatchOutcome,
}

/// `cron.trigger` 请求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronTriggerParams {
    pub cron_id: String,
    pub scheduled_at: String,
}

/// `cron.trigger` 响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CronTriggerResult {
    pub ok: bool,
}

/// `http.forward` 请求（宿主将已剥离挂载前缀的 HTTP 请求转发给 Sidecar）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpForwardParams {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Base64 编码的原始请求体字节。
    #[serde(default)]
    pub body_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<String>,
}

/// `http.forward` 响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpForwardResult {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Base64 编码的原始响应体字节。
    #[serde(default)]
    pub body_base64: String,
}

/// `webhook.github` 请求（宿主已完成 HMAC-SHA256 验签与 delivery 去重后转发）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WebhookGithubParams {
    pub delivery_id: String,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installation_id: Option<u64>,
    pub received_at: String,
    pub payload: Value,
}

/// `webhook.github` 响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookGithubResult {
    pub accepted: bool,
}

/// `host.shutdown` 请求：通知 Sidecar 优雅停机。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostShutdownParams {
    #[serde(default)]
    pub reason: String,
    #[serde(default = "default_grace_ms")]
    pub grace_period_ms: u64,
}

/// `host.shutdown` 响应。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostShutdownResult {
    pub ack: bool,
}

const fn default_priority() -> i32 {
    100
}
const fn default_grace_ms() -> u64 {
    5_000
}
fn default_error_code() -> String {
    "PLUGIN_ERROR".to_owned()
}
const fn default_true_flag() -> bool {
    true
}
