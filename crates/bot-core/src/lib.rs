//! `Hx-qqbot` 宿主核心运行时服务：
//! - [`config`]：强类型 TOML + `HX_QQBOT__*` 环境变量配置与严格脱敏 `Debug`
//! - [`crypto`]：`ChaCha20Poly1305` AEAD 加密（`enc:v1`）与 HMAC-SHA256 常量时间签名
//! - [`store`]：SQLite WAL 单写者 + 只读连接池异步存储层（含 V1-V8 版本化 Schema 迁移）
//! - [`error_collector`]：报错工单收集、脱敏截断与用户隐私同意状态机
//! - [`router`]：声明式五层事件路由快照（`RwLock<Arc<RouteSnapshot>>`）与独占会话锁
//! - [`sender`]：多 Bot 发信管线、主动配额账本、摘要聚合与三级卡片自动降级
//! - [`media`]：可插拔 `MediaService`、插件目录 `canonicalize` 防穿越与签名 URL
//! - [`cron`]：零依赖 5 字段 Cron 调度器

#![forbid(unsafe_code)]

pub mod config;
pub mod cron;
pub mod crypto;
pub mod error;
pub mod error_collector;
mod error_redact;
mod error_redact_pct;
mod error_redact_scan;
pub mod media;
pub mod router;
pub mod sender;
pub mod store;

pub use config::{
    AccessControlConfig, AccessScope, AdminIdentity, BotConfig, ContentGuardConfig,
    DEFAULT_CONTENT_GUARD_MUTE_SECS, DEFAULT_DOC_SCAN_MAX_BYTES, DEFAULT_DOC_SCAN_TIMEOUT_MS,
    DEFAULT_GITHUB_VERIFY_CLIENT_SECRET_ENV, DEFAULT_JOIN_GATE_MUTE_SECS,
    DEFAULT_JOIN_GATE_VERIFY_TIMEOUT_SECS, DEFAULT_RL_ADMIN_MULTIPLIER, DEFAULT_RL_GROUP_LIMIT,
    DEFAULT_RL_TRUSTED_MULTIPLIER, DEFAULT_RL_USER_LIMIT, DEFAULT_RL_VIOLATION_BAN_SECS,
    DEFAULT_RL_WINDOW_SECS, DisableActionMode, GithubConfig, GithubVerifyConfig,
    GroupJoinGateConfig, GuardFailPolicy, HostConfig, MAX_CONTENT_GUARD_MUTE_SECS,
    MAX_DOC_SCAN_MAX_BYTES, MAX_DOC_SCAN_TIMEOUT_MS, MAX_JOIN_GATE_MUTE_SECS,
    MAX_RELEASE_PUSH_FILE_BYTES, MIN_DOC_SCAN_TIMEOUT_MS, MediaConfig, QuotaConfig, QuotaOverride,
    QuotaTargetKind, RateLimitConfig, RbacConfig, ReleasePushConfig, RoutingConfig, S3MediaConfig,
    SecretString, ServerConfig, StaticAccessRule, StaticCommandRateLimit, StorageConfig,
    is_protected_admin_command, is_valid_release_push_group_openid, normalize_command_name,
    normalize_github_repo, normalize_repo_list, validate_https_or_loopback_url,
};
pub use cron::{CronSchedule, CronScheduler, ScheduledCronJob};
pub use crypto::{
    HmacSigner, SecretCipher, constant_time_eq_str, decode_32byte_key, random_hex, sha256_hex,
};
pub use error::CoreError;
pub use error_collector::{
    CollectErrorInput, ErrorCollector, MAX_ERROR_DETAIL_CHARS, MAX_ERROR_SUMMARY_CHARS,
    redact_diagnostic_text, sanitize_command_token,
};
pub use media::{
    LocalMediaBackend, MediaBackend, MediaService, S3MediaBackendPlaceholder,
    normalize_allowed_content_type,
};
pub use router::{
    EventRouter, HelpEntry, MatchedGuard, MatchedObserver, PrimaryRoute, RoutePlan, RouteSnapshot,
    SessionLease,
};
pub use sender::{
    BotRuntime, DigestBuffer, DigestNotice, PASSIVE_MSG_TTL_SECS, SendPipeline, SendPriority,
    current_active_command, is_delivery_uncertain, is_qq_api_uncertain, proactive_period_key,
    with_active_command_ctx,
};
pub use store::models::{
    AuditLogEntry, GithubAccountRecord, GithubConfirmationRecord, GithubLinkWithAccount,
    GithubOauthStateRecord, KvRecord, MediaObjectRecord, NewAuditLog, NewPendingNotification,
    PendingNotificationRecord, QuotaConsumeOutcome, RbacBinding, ShortCodeVerifyOutcome,
    unix_to_rfc3339,
};
pub use store::{
    AccessPolicyRuleRecord, BanRecord, CommandDailyStatRow, CommandDailyStatsReport,
    CommandRateLimitRecord, CommandUsageAggregate, ConsentUpdateOutcome,
    DEFAULT_ERROR_INCIDENT_LIMIT, DEFAULT_OAUTH_UI_TICKET_TTL_SECS, ErrorConsentStatus,
    ErrorIncident, ErrorIncidentCounts, ErrorIncidentFilter, ErrorResolutionStatus,
    GithubVerifyRepoEntry, GithubVerifyStateRow, GroupJoinGateGroupOverride,
    GroupJoinVerificationRecord, HostMetricsSummary, HostStore, MAX_ERROR_INCIDENT_LIMIT,
    MAX_OAUTH_UI_TICKET_TTL_SECS, METRIC_ERRORS, METRIC_MSG_RECEIVED, METRIC_MSG_SENT,
    METRIC_SKIPPED, METRIC_WARNINGS, MIN_OAUTH_UI_TICKET_TTL_SECS, NewGroupJoinVerification,
    OauthUiTicketConsumeOutcome, ReserveNotifyOutcome, SendIdempotencyRecord,
    SendIdempotencyReserve, VerifyCodeConfirmOutcome, beijing_date_str, beijing_today_str,
    is_valid_oauth_ui_ticket_format,
};
