"""四级权限 `PermissionLevel`、`CommandRoute`/`CommandSubroute` 与 `EventEnvelope` 契约单测。"""

from __future__ import annotations

import pytest

from hx_qqbot_sdk import (
    CommandSubroute,
    DispatchOutcome,
    EventDispatchParams,
    EventEnvelope,
    HostClient,
    PermissionLevel,
    PluginApp,
    normalize_permission_level,
    permission_rank,
)


def test_permission_level_enum_ranks_and_labels() -> None:
    assert str(PermissionLevel.USER) == "user"
    assert str(PermissionLevel.TRUSTED) == "trusted"
    assert str(PermissionLevel.ADMIN) == "admin"
    assert str(PermissionLevel.SUPER_ADMIN) == "super_admin"

    assert permission_rank("user") == 0
    assert permission_rank("trusted") == 1
    assert permission_rank("admin") == 2
    assert permission_rank("super_admin") == 3
    assert permission_rank(PermissionLevel.SUPER_ADMIN) == 3

    assert PermissionLevel.USER.is_admin() is False
    assert PermissionLevel.TRUSTED.is_admin() is False
    assert PermissionLevel.ADMIN.is_admin() is True
    assert PermissionLevel.SUPER_ADMIN.is_admin() is True
    assert PermissionLevel.SUPER_ADMIN.display_zh() == "超级管理员"

    with pytest.raises(ValueError, match="unsupported permission level"):
        normalize_permission_level("root")


def test_command_route_and_subroute_min_level_wire_compat() -> None:
    app = PluginApp()

    @app.command("/pub", description="公开", min_level="user")
    async def _pub(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return DispatchOutcome.handled()

    @app.command("/trust", description="进阶", min_level="trusted")
    async def _trust(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return DispatchOutcome.handled()

    @app.command(
        "/ops",
        description="运维",
        min_level="super_admin",
        subcommands=[
            CommandSubroute(name="view", description="查看", min_level="trusted"),
            CommandSubroute(name="reset", description="重置", min_level="admin"),
        ],
    )
    async def _ops(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return DispatchOutcome.handled()

    @app.command("/legacy", description="旧布尔", admin_only=True)
    async def _legacy(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
        return DispatchOutcome.handled()

    by_name = {entry.name: entry for entry in app.commands}

    pub_wire = by_name["/pub"].to_wire_dict()
    assert pub_wire["min_level"] == "user"
    assert "admin_only" not in pub_wire

    trust_wire = by_name["/trust"].to_wire_dict()
    assert trust_wire["min_level"] == "trusted"
    assert "admin_only" not in trust_wire
    assert by_name["/trust"].effective_min_level() == PermissionLevel.TRUSTED

    # min_level >= admin 同步置 admin_only = True 兼容旧宿主
    ops_wire = by_name["/ops"].to_wire_dict()
    assert ops_wire["min_level"] == "super_admin"
    assert ops_wire["admin_only"] is True
    assert ops_wire["subcommands"] == [
        {"name": "view", "description": "查看", "min_level": "trusted"},
        {"name": "reset", "description": "重置", "admin_only": True, "min_level": "admin"},
    ]
    assert CommandSubroute.from_dict(ops_wire["subcommands"][1]).effective_min_level() == (
        PermissionLevel.ADMIN
    )

    # 未显式传 min_level 时不序列化 min_level，effective_min_level 回退 admin_only
    legacy_wire = by_name["/legacy"].to_wire_dict()
    assert "min_level" not in legacy_wire
    assert legacy_wire["admin_only"] is True
    assert by_name["/legacy"].effective_min_level() == PermissionLevel.ADMIN


def test_event_envelope_actor_level_compat_and_has_level() -> None:
    base = {
        "bot_id": "bot-1",
        "app_id": "app-1",
        "sandbox": True,
        "event_id": "ev-1",
        "event_type": "GROUP_AT_MESSAGE_CREATE",
        "received_at": "2026-12-08T00:00:00Z",
        "event": {},
    }

    # 旧宿主仅传 actor_is_admin=True 时自动归一为 admin
    env_legacy_admin = EventEnvelope.from_dict({**base, "actor_is_admin": True})
    assert env_legacy_admin.actor_level == PermissionLevel.ADMIN
    assert env_legacy_admin.actor_is_admin is True
    assert env_legacy_admin.has_level("user") is True
    assert env_legacy_admin.has_level("trusted") is True
    assert env_legacy_admin.has_level("admin") is True
    assert env_legacy_admin.has_level("super_admin") is False

    # 新宿主传 actor_level="trusted"
    env_trusted = EventEnvelope.from_dict({**base, "actor_level": "trusted"})
    assert env_trusted.actor_level == PermissionLevel.TRUSTED
    assert env_trusted.actor_is_admin is False
    assert env_trusted.has_level("trusted") is True
    assert env_trusted.has_level("admin") is False

    # 新宿主传 actor_level="super_admin"（即使未传 actor_is_admin，也自动同步为 True）
    env_super = EventEnvelope.from_dict({**base, "actor_level": "super_admin"})
    assert env_super.actor_level == PermissionLevel.SUPER_ADMIN
    assert env_super.actor_is_admin is True
    assert env_super.has_level("super_admin") is True
    assert env_super.to_dict()["actor_level"] == "super_admin"
    assert env_super.to_dict()["actor_is_admin"] is True

    # 未知等级安全回退，不崩溃反序列化
    env_unknown = EventEnvelope.from_dict({**base, "actor_level": "mystery_tier"})
    assert env_unknown.actor_level == PermissionLevel.USER
    assert env_unknown.has_level("trusted") is False
