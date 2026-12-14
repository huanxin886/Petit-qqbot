"""Sidecar JSON-RPC 2.0 协议常量、帧校验与强类型数据结构。

全部字段名与枚举序列化值严格以 `crates/bot-rpc-schema/src/` 为准。
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum, StrEnum
from typing import Any

from ._rpc_codec import (
    JSONRPC_VERSION,
    HostShutdownParams,
    HttpForwardParams,
    HttpForwardResult,
    RpcId,
    WebhookGithubParams,
    encode_request,
    encode_response_err,
    encode_response_ok,
    parse_rpc_frame,
)
from .models import PermissionLevel, normalize_permission_level, permission_rank

PROTOCOL_VERSION = "1.0"
SDK_NAME = "hx-qqbot-sdk-python"
SDK_VERSION = "0.1.0"


class EnvKeys:
    """宿主注入给 Sidecar 子进程的 6 个标准环境变量名。"""

    BOT_PLUGIN_ID = "BOT_PLUGIN_ID"
    BOT_RPC_WS_URL = "BOT_RPC_WS_URL"
    BOT_MEDIA_HTTP_URL = "BOT_MEDIA_HTTP_URL"
    BOT_PLUGIN_TOKEN = "BOT_PLUGIN_TOKEN"
    BOT_PLUGIN_DATA_DIR = "BOT_PLUGIN_DATA_DIR"
    BOT_PLUGIN_TMP_DIR = "BOT_PLUGIN_TMP_DIR"


class HeaderNames:
    """WS 建连与 HTTP 富媒体上传请求头常量。"""

    AUTHORIZATION = "Authorization"
    PLUGIN_ID = "X-Plugin-Id"
    MEDIA_FILE_TYPE = "X-Media-File-Type"
    MEDIA_FILENAME = "X-Media-Filename"


class Methods:
    """全部 JSON-RPC 2.0 方法名常量。"""

    # Sidecar -> Host
    PLUGIN_HELLO = "plugin.hello"
    PLUGIN_REGISTER = "plugin.register"
    PLUGIN_HEARTBEAT = "plugin.heartbeat"

    QQ_SEND = "qq.send"
    QQ_INTERACTION_ACK = "qq.interaction_ack"
    QQ_RECALL = "qq.recall"
    QQ_MODERATE = "qq.moderate"

    MEDIA_REGISTER_FILE = "media.register_file"
    MEDIA_PUBLIC_URL = "media.public_url"

    KV_GET = "kv.get"
    KV_SET = "kv.set"
    KV_DELETE = "kv.delete"
    KV_LIST = "kv.list"

    SESSION_ACQUIRE = "session.acquire"
    SESSION_RELEASE = "session.release"

    INBOX_LIST = "inbox.list"
    INBOX_DRAIN = "inbox.drain"

    ERROR_REPORT = "error.report"

    GITHUB_BINDING_STATUS = "github.binding_status"
    GITHUB_START_BIND = "github.start_bind"
    GITHUB_CONFIRM_CODE = "github.confirm_code"
    GITHUB_UNBIND = "github.unbind"
    GITHUB_AS_USER_ACTION = "github.as_user_action"
    GITHUB_INSTALLATION_REQUEST = "github.installation_request"
    GITHUB_VERIFY_START = "github.verify_start"
    GITHUB_VERIFY_CONFIRM = "github.verify_confirm"
    GITHUB_VERIFY_STATUS = "github.verify_status"
    GITHUB_VERIFY_REPOS_LIST = "github.verify_repos_list"
    GITHUB_VERIFY_REPOS_ADD = "github.verify_repos_add"
    GITHUB_VERIFY_REPOS_REMOVE = "github.verify_repos_remove"

    # Host -> Sidecar
    EVENT_GUARD = "event.guard"
    EVENT_DISPATCH = "event.dispatch"
    CRON_TRIGGER = "cron.trigger"
    HTTP_FORWARD = "http.forward"
    WEBHOOK_GITHUB = "webhook.github"
    HOST_SHUTDOWN = "host.shutdown"


class Capability(StrEnum):
    """插件最小权限白名单枚举。"""

    QQ_SEND_PASSIVE = "qq:send_passive"
    QQ_SEND_PROACTIVE = "qq:send_proactive"
    QQ_MODERATION = "qq:moderation"
    QQ_GUILD_MANAGE = "qq:guild_manage"
    MEDIA_UPLOAD = "media:upload"
    MEDIA_PUBLIC_URL = "media:public_url"
    KV_RW = "kv:rw"
    CRON_REGISTER = "cron:register"
    HTTP_MOUNT = "http:mount"
    SESSION_LOCK = "session:lock"
    INBOX_READ = "inbox:read"
    GITHUB_READ = "github:read"
    GITHUB_WRITE_AS_USER = "github:write_as_user"
    GITHUB_VERIFY = "github:verify"


class RouteScope(StrEnum):
    """指令生效的场景范围。"""

    GROUP = "group"
    C2C = "c2c"
    GUILD = "guild"
    DIRECT_MESSAGE = "direct_message"


class FileType(IntEnum):
    """QQ OpenAPI v2 富媒体文件类型。"""

    IMAGE = 1
    VIDEO = 2
    VOICE = 3
    FILE = 4


class InteractionAckCode(IntEnum):
    """`qq.interaction_ack` 回执状态码。"""

    SUCCESS = 0
    FAILED = 1
    TOO_FREQUENT = 2
    DUPLICATE = 3
    NO_PERMISSION = 4
    ADMIN_ONLY = 5


class JoinRequestDecision(StrEnum):
    """入群申请审批结论。"""

    APPROVE = "approve"
    REJECT = "reject"


class GuardAction(StrEnum):
    """前置事件守卫判定动作。"""

    ALLOW = "allow"
    BLOCK = "block"


class PrReviewEvent(StrEnum):
    """Pull Request Review 提交类型。"""

    APPROVE = "APPROVE"
    REQUEST_CHANGES = "REQUEST_CHANGES"
    COMMENT = "COMMENT"


class MergeMethod(StrEnum):
    """Pull Request 合并方式。"""

    MERGE = "merge"
    SQUASH = "squash"
    REBASE = "rebase"


class VerifyPassReason(StrEnum):
    """只读 GitHub 身份与活跃度校验通过路径。"""

    ACTIVE_DEVELOPER = "active_developer"
    BOUND_REPO_CONTRIBUTOR = "bound_repo_contributor"
    BOTH = "both"
    NONE = "none"


# ---- 公共模型 ----


@dataclass(frozen=True, slots=True)
class MessageTarget:
    """统一发信目标，屏蔽群聊/单聊/子频道/私信路径差异。"""

    kind: str
    group_openid: str | None = None
    openid: str | None = None
    channel_id: str | None = None
    guild_id: str | None = None

    @classmethod
    def group(cls, group_openid: str) -> MessageTarget:
        return cls(kind="group", group_openid=group_openid)

    @classmethod
    def c2c(cls, openid: str) -> MessageTarget:
        return cls(kind="c2c", openid=openid)

    @classmethod
    def channel(cls, channel_id: str) -> MessageTarget:
        return cls(kind="channel", channel_id=channel_id)

    @classmethod
    def direct_message(cls, guild_id: str) -> MessageTarget:
        return cls(kind="direct_message", guild_id=guild_id)

    def target_key(self) -> str:
        """生成稳定的短键（与 Rust `MessageTarget::target_key` 一致）。"""
        if self.kind == "group":
            return f"group:{self.group_openid}"
        if self.kind == "c2c":
            return f"c2c:{self.openid}"
        if self.kind == "channel":
            return f"channel:{self.channel_id}"
        if self.kind == "direct_message":
            return f"dm:{self.guild_id}"
        raise ValueError(f"unsupported MessageTarget kind: {self.kind!r}")

    def to_dict(self) -> dict[str, str]:
        if self.kind == "group" and self.group_openid is not None:
            return {"kind": "group", "group_openid": self.group_openid}
        if self.kind == "c2c" and self.openid is not None:
            return {"kind": "c2c", "openid": self.openid}
        if self.kind == "channel" and self.channel_id is not None:
            return {"kind": "channel", "channel_id": self.channel_id}
        if self.kind == "direct_message" and self.guild_id is not None:
            return {"kind": "direct_message", "guild_id": self.guild_id}
        raise ValueError(f"invalid MessageTarget: {self!r}")

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MessageTarget:
        kind = raw.get("kind")
        if kind == "group":
            return cls.group(str(raw["group_openid"]))
        if kind == "c2c":
            return cls.c2c(str(raw["openid"]))
        if kind == "channel":
            return cls.channel(str(raw["channel_id"]))
        if kind == "direct_message":
            return cls.direct_message(str(raw["guild_id"]))
        raise ValueError(f"unsupported MessageTarget kind: {kind!r}")


@dataclass(slots=True)
class EventEnvelope:
    """宿主下发的标准化 QQ 事件信封（保留未知事件原始 JSON）。"""

    bot_id: str
    app_id: str
    sandbox: bool
    event_id: str
    event_type: str
    received_at: str
    event: dict[str, Any]
    source_target: MessageTarget | None = None
    actor_openid: str | None = None
    actor_is_admin: bool = False
    actor_level: PermissionLevel | str = PermissionLevel.USER
    msg_id: str | None = None
    interaction_id: str | None = None
    text_content: str | None = None

    def __post_init__(self) -> None:
        norm = normalize_permission_level(self.actor_level)
        if norm == PermissionLevel.USER and self.actor_is_admin:
            norm = PermissionLevel.ADMIN
        self.actor_level = norm
        if norm.is_admin():
            self.actor_is_admin = True

    def effective_actor_level(self) -> PermissionLevel:
        """返回生效的四级权限（兼容仅设置 `actor_is_admin=True` 的旧调用方）。"""
        norm = normalize_permission_level(self.actor_level)
        if norm == PermissionLevel.USER and self.actor_is_admin:
            return PermissionLevel.ADMIN
        return norm

    def has_level(self, min_level: PermissionLevel | str) -> bool:
        """判断当前发送者是否满足最低权限等级要求。"""
        return permission_rank(self.effective_actor_level()) >= permission_rank(min_level)

    @property
    def button_data(self) -> str | None:
        """提取 `INTERACTION_CREATE` 事件中的 `data.resolved.button_data`。"""
        resolved = self._interaction_resolved()
        val = resolved.get("button_data") if resolved else None
        return str(val) if isinstance(val, str) else None

    @property
    def button_id(self) -> str | None:
        """提取 `INTERACTION_CREATE` 事件中的 `data.resolved.button_id`。"""
        resolved = self._interaction_resolved()
        val = resolved.get("button_id") if resolved else None
        return str(val) if isinstance(val, str) else None

    def _interaction_resolved(self) -> dict[str, Any] | None:
        payload = self.event.get("d")
        if not isinstance(payload, dict):
            return None
        data = payload.get("data")
        if not isinstance(data, dict):
            return None
        resolved = data.get("resolved")
        return resolved if isinstance(resolved, dict) else None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "bot_id": self.bot_id,
            "app_id": self.app_id,
            "sandbox": self.sandbox,
            "event_id": self.event_id,
            "event_type": self.event_type,
            "received_at": self.received_at,
            "event": self.event,
        }
        if self.source_target is not None:
            out["source_target"] = self.source_target.to_dict()
        if self.actor_openid is not None:
            out["actor_openid"] = self.actor_openid
        if self.actor_is_admin:
            out["actor_is_admin"] = True
        eff_level = self.effective_actor_level()
        out["actor_level"] = str(eff_level)
        if self.msg_id is not None:
            out["msg_id"] = self.msg_id
        if self.interaction_id is not None:
            out["interaction_id"] = self.interaction_id
        if self.text_content is not None:
            out["text_content"] = self.text_content
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EventEnvelope:
        target_raw = raw.get("source_target")
        actor_is_admin = bool(raw.get("actor_is_admin", False))
        raw_level = raw.get("actor_level")
        if isinstance(raw_level, str) and raw_level.strip():
            try:
                parsed_level = normalize_permission_level(raw_level)
            except ValueError:
                parsed_level = PermissionLevel.ADMIN if actor_is_admin else PermissionLevel.USER
        else:
            parsed_level = PermissionLevel.ADMIN if actor_is_admin else PermissionLevel.USER
        return cls(
            bot_id=str(raw["bot_id"]),
            app_id=str(raw["app_id"]),
            sandbox=bool(raw["sandbox"]),
            event_id=str(raw["event_id"]),
            event_type=str(raw["event_type"]),
            received_at=str(raw["received_at"]),
            event=raw["event"] if isinstance(raw["event"], dict) else {"raw": raw["event"]},
            source_target=(
                MessageTarget.from_dict(target_raw) if isinstance(target_raw, dict) else None
            ),
            actor_openid=raw.get("actor_openid"),
            actor_is_admin=actor_is_admin or parsed_level.is_admin(),
            actor_level=parsed_level,
            msg_id=raw.get("msg_id"),
            interaction_id=raw.get("interaction_id"),
            text_content=raw.get("text_content"),
        )


# ---- Host -> Sidecar 请求/响应模型 ----


@dataclass(slots=True)
class EventGuardParams:
    guard_id: str
    envelope: EventEnvelope

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EventGuardParams:
        return cls(guard_id=str(raw["guard_id"]), envelope=EventEnvelope.from_dict(raw["envelope"]))


@dataclass(frozen=True, slots=True)
class EventGuardResult:
    action: GuardAction
    reason: str | None = None

    @classmethod
    def allow(cls) -> EventGuardResult:
        return cls(action=GuardAction.ALLOW)

    @classmethod
    def block(cls, reason: str | None = None) -> EventGuardResult:
        return cls(action=GuardAction.BLOCK, reason=reason)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"action": str(GuardAction(self.action))}
        if self.reason is not None:
            out["reason"] = self.reason
        return out


@dataclass(frozen=True, slots=True)
class DispatchOutcome:
    kind: str

    @classmethod
    def handled(cls) -> DispatchOutcome:
        return cls(kind="handled")

    @classmethod
    def ignored(cls) -> DispatchOutcome:
        return cls(kind="ignored")

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind}


@dataclass(slots=True)
class EventDispatchParams:
    route_kind: str
    envelope: EventEnvelope
    route_key: str | None = None
    command_args: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EventDispatchParams:
        return cls(
            route_kind=str(raw["route_kind"]),
            route_key=raw.get("route_key"),
            command_args=raw.get("command_args"),
            envelope=EventEnvelope.from_dict(raw["envelope"]),
        )


@dataclass(frozen=True, slots=True)
class CronTriggerParams:
    cron_id: str
    scheduled_at: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CronTriggerParams:
        return cls(cron_id=str(raw["cron_id"]), scheduled_at=str(raw["scheduled_at"]))


@dataclass(frozen=True, slots=True)
class ErrorReportParams:
    """`error.report` 错误上报请求参数（严格对齐 Rust `ErrorReportParams` 线格式）。"""

    bot_id: str
    command: str
    error_code: str = "PLUGIN_ERROR"
    error_summary: str = ""
    error_detail: str = ""
    actor_openid: str = ""
    source_target: MessageTarget | None = None
    reply_msg_id: str | None = None
    reply_event_id: str | None = None
    send_card: bool = True

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "bot_id": self.bot_id,
            "command": self.command,
            "error_code": self.error_code,
            "error_summary": self.error_summary,
            "error_detail": self.error_detail,
            "actor_openid": self.actor_openid,
            "send_card": bool(self.send_card),
        }
        if self.source_target is not None:
            out["source_target"] = self.source_target.to_dict()
        if self.reply_msg_id is not None:
            out["reply_msg_id"] = self.reply_msg_id
        if self.reply_event_id is not None:
            out["reply_event_id"] = self.reply_event_id
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ErrorReportParams:
        target_raw = raw.get("source_target")
        return cls(
            bot_id=str(raw["bot_id"]),
            command=str(raw["command"]),
            error_code=str(raw.get("error_code") or "PLUGIN_ERROR"),
            error_summary=str(raw.get("error_summary", "")),
            error_detail=str(raw.get("error_detail", "")),
            actor_openid=str(raw.get("actor_openid", "")),
            source_target=(
                MessageTarget.from_dict(target_raw) if isinstance(target_raw, dict) else None
            ),
            reply_msg_id=raw.get("reply_msg_id"),
            reply_event_id=raw.get("reply_event_id"),
            send_card=bool(raw.get("send_card", True)),
        )


@dataclass(frozen=True, slots=True)
class ErrorReportResult:
    """`error.report` 宿主返回结果。"""

    incident_id: str
    consent_status: str
    card_sent: bool
    consent_allowed: bool = False
    diagnostic_level: str = "user"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ErrorReportResult:
        return cls(
            incident_id=str(raw["incident_id"]),
            consent_status=str(raw["consent_status"]),
            card_sent=bool(raw["card_sent"]),
            consent_allowed=bool(raw.get("consent_allowed", False)),
            diagnostic_level=str(raw.get("diagnostic_level") or "user"),
        )


# ---- Sidecar -> Host 响应模型与受控动作工厂（从 models.py 统一 re-export） ----

from .models import (  # noqa: E402, F401
    CommandSubroute,
    GithubAsUserActionResult,
    GithubBindingStatusResult,
    GithubConfirmCodeResult,
    GithubInstallationRequestResult,
    GithubStartBindResult,
    GithubUserAction,
    GithubVerifyRecord,
    GithubVerifyRepoMatch,
    GithubVerifyRepoMutateParams,
    GithubVerifyRepoMutateResult,
    GithubVerifyReposListResult,
    GithubVerifyStartResult,
    GithubVerifyStatusResult,
    InboxDrainResult,
    InboxItem,
    InboxListResult,
    KvEntry,
    KvGetResult,
    KvListResult,
    MediaPublicUrlResult,
    MediaRegisterFileResult,
    MessageBody,
    ModerateAction,
    PluginHelloResult,
    PluginRegisterResult,
    QqSendResult,
    SessionAcquireResult,
)

__all__ = [
    "JSONRPC_VERSION",
    "PROTOCOL_VERSION",
    "SDK_NAME",
    "SDK_VERSION",
    "Capability",
    "CommandSubroute",
    "CronTriggerParams",
    "DispatchOutcome",
    "EnvKeys",
    "ErrorReportParams",
    "ErrorReportResult",
    "EventDispatchParams",
    "EventEnvelope",
    "EventGuardParams",
    "EventGuardResult",
    "FileType",
    "GithubAsUserActionResult",
    "GithubBindingStatusResult",
    "GithubConfirmCodeResult",
    "GithubInstallationRequestResult",
    "GithubStartBindResult",
    "GithubUserAction",
    "GithubVerifyRecord",
    "GithubVerifyRepoMatch",
    "GithubVerifyRepoMutateParams",
    "GithubVerifyRepoMutateResult",
    "GithubVerifyReposListResult",
    "GithubVerifyStartResult",
    "GithubVerifyStatusResult",
    "GuardAction",
    "HeaderNames",
    "HostShutdownParams",
    "HttpForwardParams",
    "HttpForwardResult",
    "InboxDrainResult",
    "InboxItem",
    "InboxListResult",
    "InteractionAckCode",
    "JoinRequestDecision",
    "KvEntry",
    "KvGetResult",
    "KvListResult",
    "MediaPublicUrlResult",
    "MediaRegisterFileResult",
    "MergeMethod",
    "MessageBody",
    "MessageTarget",
    "Methods",
    "ModerateAction",
    "PermissionLevel",
    "PluginHelloResult",
    "PluginRegisterResult",
    "PrReviewEvent",
    "QqSendResult",
    "RouteScope",
    "RpcId",
    "SessionAcquireResult",
    "VerifyPassReason",
    "WebhookGithubParams",
    "encode_request",
    "encode_response_err",
    "encode_response_ok",
    "normalize_permission_level",
    "parse_rpc_frame",
    "permission_rank",
]
