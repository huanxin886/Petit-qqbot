"""Sidecar -> Host RPC 响应模型与受控动作构造工厂。

由 `hx_qqbot_sdk.protocol` 统一 re-export，保持对外导入路径不变。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from .card import CardSpec, RenderMode

if TYPE_CHECKING:
    from .protocol import (
        JoinRequestDecision,
        MergeMethod,
        MessageTarget,
        PrReviewEvent,
        VerifyPassReason,
    )


class PermissionLevel(StrEnum):
    """四级权限等级（与 Rust `bot_rpc_schema::PermissionLevel` 线格式严格一致）。"""

    USER = "user"
    TRUSTED = "trusted"
    ADMIN = "admin"
    SUPER_ADMIN = "super_admin"

    @property
    def numeric(self) -> int:
        return _PERMISSION_RANKS[self]

    def is_admin(self) -> bool:
        return self.numeric >= _PERMISSION_RANKS[PermissionLevel.ADMIN]

    def display_zh(self) -> str:
        return _PERMISSION_DISPLAY_ZH[self]


_PERMISSION_RANKS: dict[PermissionLevel, int] = {
    PermissionLevel.USER: 0,
    PermissionLevel.TRUSTED: 1,
    PermissionLevel.ADMIN: 2,
    PermissionLevel.SUPER_ADMIN: 3,
}

_PERMISSION_DISPLAY_ZH: dict[PermissionLevel, str] = {
    PermissionLevel.USER: "普通成员",
    PermissionLevel.TRUSTED: "受信任成员",
    PermissionLevel.ADMIN: "管理员",
    PermissionLevel.SUPER_ADMIN: "超级管理员",
}


def normalize_permission_level(level: PermissionLevel | str) -> PermissionLevel:
    """将权限字符串或枚举规范化为 `PermissionLevel`（非法值立即抛 `ValueError`）。"""
    if isinstance(level, PermissionLevel):
        return level
    cleaned = str(level).strip().lower()
    try:
        return PermissionLevel(cleaned)
    except ValueError as exc:
        raise ValueError(f"unsupported permission level: {level!r}") from exc


def permission_rank(level: PermissionLevel | str) -> int:
    """返回四级权限的数值等级（`user=0, trusted=1, admin=2, super_admin=3`）。"""
    return _PERMISSION_RANKS[normalize_permission_level(level)]


@dataclass(frozen=True, slots=True)
class CommandSubroute:
    """复合指令的子命令元数据（供宿主 `/help` 按权限动态分组展示）。"""

    name: str
    description: str = ""
    admin_only: bool = False
    min_level: PermissionLevel | str | None = None

    def __post_init__(self) -> None:
        if self.min_level is not None:
            norm = normalize_permission_level(self.min_level)
            object.__setattr__(self, "min_level", norm)
            # 对齐 Rust 兼容契约：min_level >= admin 时同步置 admin_only = True
            if norm.is_admin() and not self.admin_only:
                object.__setattr__(self, "admin_only", True)

    def effective_min_level(self) -> PermissionLevel:
        if self.min_level is not None:
            return normalize_permission_level(self.min_level)
        return PermissionLevel.ADMIN if self.admin_only else PermissionLevel.USER

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "description": self.description}
        if self.admin_only:
            out["admin_only"] = True
        if self.min_level is not None:
            out["min_level"] = str(normalize_permission_level(self.min_level))
        return out

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CommandSubroute:
        raw_min = raw.get("min_level")
        return cls(
            name=str(raw["name"]),
            description=str(raw.get("description", "")),
            admin_only=bool(raw.get("admin_only", False)),
            min_level=normalize_permission_level(raw_min) if raw_min is not None else None,
        )


@dataclass(frozen=True, slots=True)
class PluginHelloResult:
    host_version: str
    protocol_version: str
    granted_capabilities: list[str]
    heartbeat_interval_ms: int
    bot_ids: list[str]

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PluginHelloResult:
        return cls(
            host_version=str(raw["host_version"]),
            protocol_version=str(raw["protocol_version"]),
            granted_capabilities=[str(c) for c in raw.get("granted_capabilities", [])],
            heartbeat_interval_ms=int(raw["heartbeat_interval_ms"]),
            bot_ids=[str(b) for b in raw.get("bot_ids", [])],
        )


@dataclass(frozen=True, slots=True)
class PluginRegisterResult:
    registered: bool
    warnings: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PluginRegisterResult:
        return cls(
            registered=bool(raw["registered"]),
            warnings=[str(w) for w in raw.get("warnings", [])],
        )


@dataclass(frozen=True, slots=True)
class QqSendResult:
    rendered_mode: RenderMode
    message_id: str | None = None
    timestamp: str | None = None
    queued_to_inbox: bool = False
    inbox_item_id: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> QqSendResult:
        return cls(
            message_id=raw.get("message_id"),
            timestamp=raw.get("timestamp"),
            rendered_mode=RenderMode(raw.get("rendered_mode", RenderMode.PLAIN_TEXT)),
            queued_to_inbox=bool(raw.get("queued_to_inbox", False)),
            inbox_item_id=raw.get("inbox_item_id"),
        )


@dataclass(frozen=True, slots=True)
class MediaRegisterFileResult:
    media_id: str
    size_bytes: int
    sha256: str
    expires_at: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MediaRegisterFileResult:
        return cls(
            media_id=str(raw["media_id"]),
            size_bytes=int(raw["size_bytes"]),
            sha256=str(raw["sha256"]),
            expires_at=raw.get("expires_at"),
        )


@dataclass(frozen=True, slots=True)
class MediaPublicUrlResult:
    url: str
    expires_at: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> MediaPublicUrlResult:
        return cls(url=str(raw["url"]), expires_at=str(raw["expires_at"]))


@dataclass(frozen=True, slots=True)
class KvGetResult:
    found: bool
    value: Any = None
    expires_at: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> KvGetResult:
        return cls(
            found=bool(raw["found"]),
            value=raw.get("value"),
            expires_at=raw.get("expires_at"),
        )


@dataclass(frozen=True, slots=True)
class KvEntry:
    key: str
    value: Any
    expires_at: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> KvEntry:
        return cls(key=str(raw["key"]), value=raw.get("value"), expires_at=raw.get("expires_at"))


@dataclass(frozen=True, slots=True)
class KvListResult:
    entries: list[KvEntry]
    next_cursor: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> KvListResult:
        return cls(
            entries=[KvEntry.from_dict(e) for e in raw.get("entries", [])],
            next_cursor=raw.get("next_cursor"),
        )


@dataclass(frozen=True, slots=True)
class SessionAcquireResult:
    acquired: bool
    lease_token: str | None = None
    owner_plugin_id: str | None = None
    expires_at: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SessionAcquireResult:
        return cls(
            acquired=bool(raw["acquired"]),
            lease_token=raw.get("lease_token"),
            owner_plugin_id=raw.get("owner_plugin_id"),
            expires_at=raw.get("expires_at"),
        )


@dataclass(frozen=True, slots=True)
class InboxItem:
    id: str
    bot_id: str
    target: MessageTarget
    plugin_id: str
    body: dict[str, Any]
    created_at: str

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> InboxItem:
        from .protocol import MessageTarget

        return cls(
            id=str(raw["id"]),
            bot_id=str(raw["bot_id"]),
            target=MessageTarget.from_dict(raw["target"]),
            plugin_id=str(raw["plugin_id"]),
            body=dict(raw["body"]),
            created_at=str(raw["created_at"]),
        )


@dataclass(frozen=True, slots=True)
class InboxListResult:
    items: list[InboxItem]
    total: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> InboxListResult:
        return cls(
            items=[InboxItem.from_dict(i) for i in raw.get("items", [])],
            total=int(raw.get("total", 0)),
        )


@dataclass(frozen=True, slots=True)
class InboxDrainResult:
    items: list[InboxItem]
    remaining: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> InboxDrainResult:
        return cls(
            items=[InboxItem.from_dict(i) for i in raw.get("items", [])],
            remaining=int(raw.get("remaining", 0)),
        )


@dataclass(frozen=True, slots=True)
class GithubBindingStatusResult:
    bound: bool
    github_login: str | None = None
    github_user_id: int | None = None
    avatar_url: str | None = None
    bound_at: str | None = None
    scopes: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubBindingStatusResult:
        return cls(
            bound=bool(raw["bound"]),
            github_login=raw.get("github_login"),
            github_user_id=raw.get("github_user_id"),
            avatar_url=raw.get("avatar_url"),
            bound_at=raw.get("bound_at"),
            scopes=[str(s) for s in raw.get("scopes", [])],
        )


@dataclass(frozen=True, slots=True)
class GithubStartBindResult:
    authorize_url: str
    expires_at: str
    requires_confirm_code: bool = False

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubStartBindResult:
        return cls(
            authorize_url=str(raw["authorize_url"]),
            expires_at=str(raw["expires_at"]),
            requires_confirm_code=bool(raw.get("requires_confirm_code", False)),
        )


@dataclass(frozen=True, slots=True)
class GithubConfirmCodeResult:
    bound: bool
    github_login: str
    github_user_id: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubConfirmCodeResult:
        return cls(
            bound=bool(raw["bound"]),
            github_login=str(raw["github_login"]),
            github_user_id=int(raw["github_user_id"]),
        )


@dataclass(frozen=True, slots=True)
class GithubAsUserActionResult:
    status: int
    data: Any
    actor_login: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubAsUserActionResult:
        return cls(
            status=int(raw["status"]),
            data=raw.get("data"),
            actor_login=raw.get("actor_login"),
        )


@dataclass(frozen=True, slots=True)
class GithubInstallationRequestResult:
    status: int
    data: Any

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubInstallationRequestResult:
        return cls(status=int(raw["status"]), data=raw.get("data"))


# ---- 只读 GitHub 身份与活跃度校验响应模型（严禁含任何 token 字段） ----


@dataclass(frozen=True, slots=True)
class GithubVerifyStartResult:
    mode: str
    authorize_url: str
    expires_at: str
    require_short_code: bool = False
    target_repos_count: int = 0

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubVerifyStartResult:
        return cls(
            mode=str(raw["mode"]),
            authorize_url=str(raw["authorize_url"]),
            expires_at=str(raw["expires_at"]),
            require_short_code=bool(raw.get("require_short_code", False)),
            target_repos_count=int(raw.get("target_repos_count", 0)),
        )


@dataclass(frozen=True, slots=True)
class GithubVerifyRepoMatch:
    repo: str
    starred: bool
    pr_count: int
    issue_count: int

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubVerifyRepoMatch:
        return cls(
            repo=str(raw["repo"]),
            starred=bool(raw.get("starred", False)),
            pr_count=int(raw.get("pr_count", 0)),
            issue_count=int(raw.get("issue_count", 0)),
        )


@dataclass(frozen=True, slots=True)
class GithubVerifyRecord:
    bot_id: str
    qq_openid: str
    github_id: int
    github_login: str
    public_repos: int
    recent_days: int
    recent_pr_count: int
    recent_issue_count: int
    path_a_passed: bool
    path_b_passed: bool
    passed: bool
    pass_reason: VerifyPassReason
    verified_at: str
    avatar_url: str | None = None
    checked_repos: list[str] = field(default_factory=list)
    matched_repos: list[GithubVerifyRepoMatch] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubVerifyRecord:
        from .protocol import VerifyPassReason

        return cls(
            bot_id=str(raw["bot_id"]),
            qq_openid=str(raw["qq_openid"]),
            github_id=int(raw["github_id"]),
            github_login=str(raw["github_login"]),
            avatar_url=raw.get("avatar_url"),
            public_repos=int(raw["public_repos"]),
            recent_days=int(raw["recent_days"]),
            recent_pr_count=int(raw["recent_pr_count"]),
            recent_issue_count=int(raw["recent_issue_count"]),
            path_a_passed=bool(raw["path_a_passed"]),
            path_b_passed=bool(raw["path_b_passed"]),
            passed=bool(raw["passed"]),
            pass_reason=VerifyPassReason(str(raw["pass_reason"])),
            checked_repos=[str(r) for r in raw.get("checked_repos", [])],
            matched_repos=[
                GithubVerifyRepoMatch.from_dict(m) for m in raw.get("matched_repos", [])
            ],
            verified_at=str(raw["verified_at"]),
        )


@dataclass(frozen=True, slots=True)
class GithubVerifyStatusResult:
    verified: bool
    record: GithubVerifyRecord | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubVerifyStatusResult:
        rec = raw.get("record")
        return cls(
            verified=bool(raw["verified"]),
            record=GithubVerifyRecord.from_dict(rec) if isinstance(rec, dict) else None,
        )


@dataclass(frozen=True, slots=True)
class GithubVerifyReposListResult:
    static_repos: list[str] = field(default_factory=list)
    dynamic_repos: list[str] = field(default_factory=list)
    effective_repos: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubVerifyReposListResult:
        return cls(
            static_repos=[str(r) for r in raw.get("static_repos", [])],
            dynamic_repos=[str(r) for r in raw.get("dynamic_repos", [])],
            effective_repos=[str(r) for r in raw.get("effective_repos", [])],
        )


@dataclass(frozen=True, slots=True)
class GithubVerifyRepoMutateParams:
    """`github.verify_repos_add` / `github.verify_repos_remove` 请求参数。"""

    repo: str
    source: str | None = None
    # 逻辑 Bot ID，供宿主与 added_by 联合校验管理员 RBAC 权限
    bot_id: str | None = None
    added_by: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _compact_dict(
            {
                "repo": self.repo,
                "source": self.source,
                "bot_id": self.bot_id,
                "added_by": self.added_by,
            }
        )

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubVerifyRepoMutateParams:
        return cls(
            repo=str(raw["repo"]),
            source=str(raw["source"]) if raw.get("source") is not None else None,
            bot_id=str(raw["bot_id"]) if raw.get("bot_id") is not None else None,
            added_by=str(raw["added_by"]) if raw.get("added_by") is not None else None,
        )


@dataclass(frozen=True, slots=True)
class GithubVerifyRepoMutateResult:
    changed: bool
    effective_repos: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> GithubVerifyRepoMutateResult:
        return cls(
            changed=bool(raw["changed"]),
            effective_repos=[str(r) for r in raw.get("effective_repos", [])],
        )


class MessageBody:
    """`qq.send` `body` 字段的 wire-format 构造器。"""

    @staticmethod
    def text(content: str) -> dict[str, Any]:
        return {"kind": "text", "data": content}

    @staticmethod
    def card(spec: CardSpec | dict[str, Any]) -> dict[str, Any]:
        data = spec.to_dict() if isinstance(spec, CardSpec) else spec
        return {"kind": "card", "data": data}

    @staticmethod
    def media(media_id: str, *, caption: str | None = None) -> dict[str, Any]:
        data: dict[str, Any] = {"media_id": media_id}
        if caption is not None:
            data["caption"] = caption
        return {"kind": "media", "data": data}

    @staticmethod
    def raw_markdown(
        markdown: dict[str, Any],
        *,
        keyboard: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        data: dict[str, Any] = {"markdown": markdown}
        if keyboard is not None:
            data["keyboard"] = keyboard
        return {"kind": "raw_markdown", "data": data}


class ModerateAction:
    """`qq.moderate` 5 种受控管理动作构造器（严格匹配 Rust tagged enum）。"""

    @staticmethod
    def mute_group_member(
        group_openid: str, member_openid: str, mute_seconds: int
    ) -> dict[str, Any]:
        return {
            "action": "mute_group_member",
            "group_openid": group_openid,
            "member_openid": member_openid,
            "mute_seconds": int(mute_seconds),
        }

    @staticmethod
    def mute_group_all(
        group_openid: str, mute: bool, *, mute_seconds: int | None = None
    ) -> dict[str, Any]:
        out: dict[str, Any] = {
            "action": "mute_group_all",
            "group_openid": group_openid,
            "mute": bool(mute),
        }
        if mute_seconds is not None:
            out["mute_seconds"] = int(mute_seconds)
        return out

    @staticmethod
    def handle_group_join_request(
        group_openid: str,
        request_id: str,
        decision: JoinRequestDecision | str,
        *,
        user_openid: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        from .protocol import JoinRequestDecision

        out: dict[str, Any] = {
            "action": "handle_group_join_request",
            "group_openid": group_openid,
            "request_id": request_id,
            "decision": str(JoinRequestDecision(decision)),
        }
        if user_openid is not None:
            out["user_openid"] = user_openid
        if reason is not None:
            out["reason"] = reason
        return out

    @staticmethod
    def mute_guild_member(guild_id: str, user_id: str, mute_seconds: int) -> dict[str, Any]:
        return {
            "action": "mute_guild_member",
            "guild_id": guild_id,
            "user_id": user_id,
            "mute_seconds": int(mute_seconds),
        }

    @staticmethod
    def mute_guild_all(guild_id: str, mute_seconds: int) -> dict[str, Any]:
        return {
            "action": "mute_guild_all",
            "guild_id": guild_id,
            "mute_seconds": int(mute_seconds),
        }


class GithubUserAction:
    """`github.as_user_action` 全部 12 种受控动作构造器（绝不携带任何 token）。"""

    @staticmethod
    def get_viewer() -> dict[str, Any]:
        return {"action": "get_viewer"}

    @staticmethod
    def list_repos(
        *,
        page: int | None = None,
        per_page: int | None = None,
        visibility: str | None = None,
    ) -> dict[str, Any]:
        return _compact_dict(
            {"action": "list_repos", "page": page, "per_page": per_page, "visibility": visibility}
        )

    @staticmethod
    def get_pull_request(owner: str, repo: str, number: int) -> dict[str, Any]:
        return {"action": "get_pull_request", "owner": owner, "repo": repo, "number": int(number)}

    @staticmethod
    def get_issue(owner: str, repo: str, number: int) -> dict[str, Any]:
        return {"action": "get_issue", "owner": owner, "repo": repo, "number": int(number)}

    @staticmethod
    def create_issue_comment(owner: str, repo: str, number: int, body: str) -> dict[str, Any]:
        return {
            "action": "create_issue_comment",
            "owner": owner,
            "repo": repo,
            "number": int(number),
            "body": body,
        }

    @staticmethod
    def reply_review_comment(
        owner: str, repo: str, pull_number: int, comment_id: int, body: str
    ) -> dict[str, Any]:
        return {
            "action": "reply_review_comment",
            "owner": owner,
            "repo": repo,
            "pull_number": int(pull_number),
            "comment_id": int(comment_id),
            "body": body,
        }

    @staticmethod
    def add_labels(owner: str, repo: str, number: int, labels: list[str]) -> dict[str, Any]:
        return {
            "action": "add_labels",
            "owner": owner,
            "repo": repo,
            "number": int(number),
            "labels": list(labels),
        }

    @staticmethod
    def remove_label(owner: str, repo: str, number: int, name: str) -> dict[str, Any]:
        return {
            "action": "remove_label",
            "owner": owner,
            "repo": repo,
            "number": int(number),
            "name": name,
        }

    @staticmethod
    def submit_pr_review(
        owner: str,
        repo: str,
        number: int,
        event: PrReviewEvent | str,
        *,
        body: str | None = None,
        commit_id: str | None = None,
    ) -> dict[str, Any]:
        from .protocol import PrReviewEvent

        return _compact_dict(
            {
                "action": "submit_pr_review",
                "owner": owner,
                "repo": repo,
                "number": int(number),
                "event": str(PrReviewEvent(event)),
                "body": body,
                "commit_id": commit_id,
            }
        )

    @staticmethod
    def merge_pull_request(
        owner: str,
        repo: str,
        number: int,
        *,
        commit_title: str | None = None,
        commit_message: str | None = None,
        merge_method: MergeMethod | str | None = None,
        sha: str | None = None,
    ) -> dict[str, Any]:
        from .protocol import MergeMethod

        method_str = str(MergeMethod(merge_method)) if merge_method is not None else None
        return _compact_dict(
            {
                "action": "merge_pull_request",
                "owner": owner,
                "repo": repo,
                "number": int(number),
                "commit_title": commit_title,
                "commit_message": commit_message,
                "merge_method": method_str,
                "sha": sha,
            }
        )

    @staticmethod
    def close_issue(
        owner: str, repo: str, number: int, *, state_reason: str | None = None
    ) -> dict[str, Any]:
        return _compact_dict(
            {
                "action": "close_issue",
                "owner": owner,
                "repo": repo,
                "number": int(number),
                "state_reason": state_reason,
            }
        )

    @staticmethod
    def close_pull_request(owner: str, repo: str, number: int) -> dict[str, Any]:
        return {"action": "close_pull_request", "owner": owner, "repo": repo, "number": int(number)}


def _compact_dict(data: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in data.items() if v is not None}
