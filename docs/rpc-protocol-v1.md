# Hx-qqbot Sidecar JSON-RPC 2.0 协议规范 v1.0

> 权威 Rust Schema：`crates/bot-rpc-schema`（`PROTOCOL_VERSION = "1.0"`，`JSONRPC_VERSION = "2.0"`）。
> 本文档面向 Rust / Python / TypeScript 等多语言 Sidecar SDK，所有字段名与枚举序列化值必须与本规范严格一致。

## 1. 传输与进程环境变量

Sidecar 由宿主 `bot-supervisor` 作为独立子进程拉起，仅通过本机回环（`127.0.0.1`）通信：

- **控制与事件通道**：双向全双工 WebSocket（文本帧承载单条 JSON-RPC 2.0 JSON 对象）。
- **大文件二进制通道**：HTTP `POST`（避免图片/视频经 WebSocket Base64 膨胀）。

宿主固定注入以下 6 个环境变量（`bot_rpc_schema::env_keys`）：

| 变量名 | 说明 | 示例 |
| --- | --- | --- |
| `BOT_PLUGIN_ID` | 插件唯一 ID，匹配 `^[a-z0-9][a-z0-9_-]{0,47}$` | `github` |
| `BOT_RPC_WS_URL` | 宿主本地双向 WebSocket 地址 | `ws://127.0.0.1:18790/internal/rpc` |
| `BOT_MEDIA_HTTP_URL` | 宿主本地富媒体二进制上传地址 | `http://127.0.0.1:18790/internal/media` |
| `BOT_PLUGIN_TOKEN` | 宿主为本次运行实例签发的短期随机 Bearer 令牌 | `hxpt_...` |
| `BOT_PLUGIN_DATA_DIR` | 插件专属持久化数据目录绝对路径 | `.\data\plugins\github` |
| `BOT_PLUGIN_TMP_DIR` | 插件专属临时文件目录绝对路径 | `.\tmp\plugins\github` |

> **安全约束**：子进程默认清空无关宿主环境变量，仅透传 `plugin.toml` 中 `env_allowlist` 显式声明且符合 `[A-Za-z_][A-Za-z0-9_]*` 的变量；严禁在日志中打印 `BOT_PLUGIN_TOKEN`。

## 2. 握手、心跳与停机生命周期

```text
Sidecar                                  Host
  |-- WS Upgrade (Bearer + X-Plugin-Id) -->|
  |-- plugin.hello ----------------------->|  校验 plugin_id / token / protocol_version
  |<-- { host_version, granted_caps, ... }-|
  |-- plugin.register -------------------->|  上报指令/互动/守卫/观察者/cron/http/github 订阅
  |<-- { registered: true, warnings: [] } -|
  |                                        |
  |== 双向并发 JSON-RPC 2.0 通信 =========|  (每 heartbeat_interval_ms 上报 plugin.heartbeat)
  |                                        |
  |<-- host.shutdown { reason, grace_period_ms } -|  宿主发起优雅停机
  |-- { ack: true } ---------------------->|  立即确认，排空在途任务后发送 WS Close 退出
```

WebSocket 建连 Upgrade 请求头必须附带：

- `Authorization: Bearer <BOT_PLUGIN_TOKEN>`
- `X-Plugin-Id: <BOT_PLUGIN_ID>`

## 3. JSON-RPC 2.0 帧格式与错误码

### 3.1 帧结构

- **Request**：包含 `"jsonrpc": "2.0"`、非空 `"id"`（字符串或 64 位有符号整数）、`"method"`、`"params"`（省略时视为 `null`）。
- **Notification**：包含 `"jsonrpc": "2.0"`、`"method"`、`"params"`，不含 `"id"`（对端不得回复）。
- **Response**：包含 `"jsonrpc": "2.0"`、`"id"`，且**严格互斥**包含 `"result"`（成功时可为 `null`）或 `"error"`。

### 3.2 错误码表（`error_codes`）

| 错误码 | 常量名 | 含义 |
| ---: | --- | --- |
| `-32700` | `PARSE_ERROR` | 非法 JSON 文本 |
| `-32600` | `INVALID_REQUEST` | 非法 JSON-RPC 2.0 帧 |
| `-32601` | `METHOD_NOT_FOUND` | 方法不存在或未注册 |
| `-32602` | `INVALID_PARAMS` | 参数结构或值校验失败 |
| `-32603` | `INTERNAL_ERROR` | 内部执行异常 |
| `-32010` | `CAPABILITY_DENIED` | 插件未声明或未被授予所需 `Capability` |
| `-32011` | `UNAUTHORIZED` | 令牌无效、过期或 `plugin_id` 不匹配 |
| `-32012` | `RATE_LIMITED` | 触发本地或上游频控 |
| `-32013` | `QUOTA_EXCEEDED` | QQ 主动/被动消息配额已耗尽 |
| `-32014` | `CONFIRMATION_REQUIRED` | 高危写操作缺少二次确认 `confirmation_id` |
| `-32015` | `NOT_BOUND` | 目标 QQ 用户尚未绑定外部账号（如 GitHub） |
| `-32016` | `ROUTE_CONFLICT` | 指令名、互动前缀或 HTTP 挂载前缀与其他插件冲突 |

## 4. `Capability` 白名单与方法映射

插件必须在 `plugin.toml` 的 `capabilities` 中按最小权限原则声明能力：

| Capability 字符串 | 对应 RPC 方法 / 条件 |
| --- | --- |
| `qq:send_passive` | `qq.send`（`proactive = false`）、`qq.interaction_ack` |
| `qq:send_proactive` | `qq.send`（`proactive = true`） |
| `qq:moderation` | `qq.recall`、`qq.moderate`（群禁言/全员禁言/入群审批） |
| `qq:guild_manage` | `qq.moderate`（频道成员禁言/频道全员禁言） |
| `media:upload` | `media.register_file`、HTTP `POST BOT_MEDIA_HTTP_URL` |
| `media:public_url` | `media.public_url` |
| `kv:rw` | `kv.get`、`kv.set`、`kv.delete`、`kv.list` |
| `cron:register` | `plugin.register` 中声明非空 `crons` |
| `http:mount` | `plugin.toml` 声明 `[http_mount]` 与 `http.forward` |
| `session:lock` | `session.acquire`、`session.release` |
| `inbox:read` | `inbox.list`、`inbox.drain` |
| `github:read` | `github.binding_status`、`github.start_bind`、`github.confirm_code`、`github.unbind`、`github.installation_request`、`github.as_user_action`（只读动作） |
| `github:write_as_user` | `github.as_user_action`（写动作，高危动作额外要求二次确认） |
| `github:verify` | `github.verify_start`、`github.verify_confirm`、`github.verify_status`、`github.verify_repos_list`、`github.verify_repos_add`、`github.verify_repos_remove`（独立只读身份与活跃度校验通道） |

## 5. 公共模型

### 5.1 `MessageTarget`

```json
{ "kind": "group", "group_openid": "GRP_OPENID" }
{ "kind": "c2c", "openid": "USER_OPENID" }
{ "kind": "channel", "channel_id": "123456" }
{ "kind": "direct_message", "guild_id": "987654" }
```

### 5.2 `MessageBody`

```json
{ "kind": "text", "data": "Hello QQ" }
{ "kind": "card", "data": { "tone": "success", "title": "Build passed", "badge": "OK" } }
{ "kind": "media", "data": { "media_id": "med_01J...", "caption": "可选说明" } }
{ "kind": "raw_markdown", "data": { "markdown": { "content": "### hi" }, "keyboard": null } }
```

### 5.3 `EventEnvelope`

`event` 采用 `{"t": "<EVENT_TYPE>", "d": <payload>}` 格式，任何未知事件类型均保留原始 JSON，不得导致反序列化失败。`actor_is_admin` 由宿主在路由与分发前根据 RBAC 权威计算并注入（默认 `false`，为 `false` 时序列化可省略），供插件动态渲染分权限帮助菜单及执行纵深鉴权。

```json
{
  "bot_id": "main",
  "app_id": "10203040",
  "sandbox": false,
  "event_id": "ev_01J...",
  "event_type": "GROUP_AT_MESSAGE_CREATE",
  "received_at": "2026-12-07T09:45:00Z",
  "source_target": { "kind": "group", "group_openid": "GRP_1" },
  "actor_openid": "MEM_1",
  "actor_is_admin": false,
  "msg_id": "MSG_1",
  "interaction_id": null,
  "text_content": "/gh status",
  "event": {
    "t": "GROUP_AT_MESSAGE_CREATE",
    "d": {
      "id": "MSG_1",
      "content": "/gh status",
      "timestamp": "2026-12-07T17:45:00+08:00",
      "group_openid": "GRP_1",
      "author": { "member_openid": "MEM_1" }
    }
  }
}
```

## 6. Sidecar → Host 方法清单与 JSON 示例

### 6.1 `plugin.hello`
```json
// params
{
  "plugin_id": "github",
  "token": "hxpt_...",
  "protocol_version": "1.0",
  "sdk_name": "bot-plugin-sdk-rust",
  "sdk_version": "0.1.0",
  "plugin_version": "0.1.0"
}
// result
{
  "host_version": "0.1.0",
  "protocol_version": "1.0",
  "granted_capabilities": ["qq:send_passive", "github:read", "github:write_as_user"],
  "heartbeat_interval_ms": 15000,
  "bot_ids": ["main"]
}
```

### 6.2 `plugin.register`
```json
// params
{
  "commands": [
    {
      "name": "/gh",
      "aliases": ["/github"],
      "description": "GitHub 只读验证、仓库订阅与协作交互",
      "scopes": ["group", "c2c"],
      "priority": 50,
      "admin_only": false,
      "usage": "<子命令>",
      "category": "GitHub 验证",
      "subcommands": [
        { "name": "verify", "description": "发起只读 GitHub 活跃度验证" },
        { "name": "watch <owner/repo>", "description": "订阅仓库动态", "admin_only": true }
      ]
    }
  ],
  "interactions": [
    { "prefix": "gh:", "description": "GitHub 卡片按钮回调" }
  ],
  "guards": [
    { "id": "anti_spam", "event_types": ["GROUP_AT_MESSAGE_CREATE"], "priority": 10 }
  ],
  "observers": [
    { "id": "audit", "event_types": [] }
  ],
  "fallback": false,
  "crons": [
    { "id": "digest", "schedule": "0 9 * * *", "description": "每日摘要" }
  ],
  "github_webhook_events": ["pull_request", "issues", "issue_comment"],
  "http_enabled": false
}
// result
{ "registered": true, "warnings": [] }
```

`CommandRoute` 可选扩展字段（均带 `#[serde(default)]` 向后兼容，为 `false` / `null` / 空列表时序列化省略）：
- `admin_only: bool`：为 `true` 时仅管理员在 `/help` 可见且可执行，宿主分发前直接拦截非管理员调用。
- `usage: string?`：参数用法提示（如 `"[dark|light]"`）。
- `category: string?`：`/help` 菜单分组名（如 `"娱乐与工具"` / `"系统运维与调试"`）。
- `subcommands: CommandSubroute[]`：复合指令的子命令元数据列表，每项为 `{ name, description?, admin_only? }`；供宿主 `/help` 按 `actor_is_admin` 动态分组展开（`admin_only: true` 项对普通成员隐藏，实际执行由宿主与插件双重强制鉴权）。

### 6.3 `plugin.heartbeat`
```json
// params
{ "in_flight": 2 }
// result
{ "host_time_unix_ms": 1796636700000 }
```

### 6.4 `qq.send`
```json
// params
{
  "bot_id": "main",
  "target": { "kind": "group", "group_openid": "GRP_1" },
  "body": {
    "kind": "card",
    "data": {
      "tone": "info",
      "eyebrow": "GITHUB · example-org/example-repo · #r12",
      "title": "Add webhook verifier",
      "badge": "OPEN",
      "escape_body": true
    }
  },
  "render_mode": "auto",
  "reply_to_msg_id": "MSG_1",
  "reply_to_event_id": "ev_01J...",
  "proactive": false,
  "enqueue_on_quota_exceeded": false,
  "idempotency_key": "gh:pr:12:opened"
}
// result
{
  "message_id": "QQ_MSG_99",
  "timestamp": "1796636701",
  "rendered_mode": "native_markdown",
  "queued_to_inbox": false
}
```

### 6.5 `qq.interaction_ack`
```json
// params (code: 0=Success, 1=Failed, 2=TooFrequent, 3=Duplicate, 4=NoPermission, 5=AdminOnly)
{ "bot_id": "main", "interaction_id": "INT_1", "code": 0 }
// result
{ "ack": true }
```

### 6.6 `qq.recall`
```json
// params
{
  "bot_id": "main",
  "target": { "kind": "group", "group_openid": "GRP_1" },
  "message_id": "QQ_MSG_99",
  "hide_tip": false
}
// result
{ "recalled": true }
```

### 6.7 `qq.moderate`
`action` 支持 `mute_group_member` / `mute_group_all` / `handle_group_join_request` / `mute_guild_member` / `mute_guild_all`：
```json
// params
{
  "bot_id": "main",
  "action": {
    "action": "mute_group_member",
    "group_openid": "GRP_1",
    "member_openid": "MEM_2",
    "mute_seconds": 600
  }
}
// result
{ "ok": true }
```

### 6.8 `media.register_file` 与 HTTP 二进制上传
- HTTP 上传：`POST <BOT_MEDIA_HTTP_URL>`
  - 请求头：`Authorization: Bearer <token>`、`Content-Type: image/png`、`X-Plugin-Id: <id>`、`X-Media-File-Type: 1`（`1`=Image, `2`=Video, `3`=Voice, `4`=File）、`X-Media-Filename: chart.png`
  - 请求体：原始文件字节；响应 JSON 与 `media.register_file` 相同。
- RPC 登记本地文件（路径必须位于 `BOT_PLUGIN_DATA_DIR` 或 `BOT_PLUGIN_TMP_DIR` 内）：
```json
// params
{ "path": "chart.png", "file_type": 1, "filename": "chart.png", "content_type": "image/png", "ttl_seconds": 3600 }
// result
{ "media_id": "med_01J...", "size_bytes": 48120, "sha256": "...", "expires_at": "2026-12-07T10:45:00Z" }
```

### 6.9 `media.public_url`
```json
// params
{ "media_id": "med_01J...", "ttl_seconds": 600 }
// result
{ "url": "https://bot.example.com/media/med_01J...?sig=...", "expires_at": "2026-12-07T09:55:00Z" }
```

### 6.10 `kv.get` / `kv.set` / `kv.delete` / `kv.list`
命名空间按 `plugin_id` 自动隔离：
```json
// kv.get params -> result
{ "key": "repo:default" }
{ "found": true, "value": "example-org/example-repo", "expires_at": null }

// kv.set params -> result
{ "key": "repo:default", "value": "example-org/example-repo", "ttl_seconds": 86400 }
{ "ok": true }

// kv.delete params -> result
{ "key": "repo:default" }
{ "deleted": true }

// kv.list params -> result
{ "prefix": "repo:", "limit": 50, "cursor": null }
{ "entries": [{ "key": "repo:default", "value": "example-org/example-repo" }], "next_cursor": null }
```

### 6.11 `session.acquire` / `session.release`
```json
// session.acquire params -> result
{ "session_key": "group:GRP_1:MEM_1", "ttl_seconds": 120, "metadata": { "step": "await_comment" } }
{ "acquired": true, "lease_token": "lease_01J...", "owner_plugin_id": "github", "expires_at": "2026-12-07T09:47:00Z" }

// session.release params -> result
{ "session_key": "group:GRP_1:MEM_1", "lease_token": "lease_01J..." }
{ "released": true }
```

### 6.12 `inbox.list` / `inbox.drain`
```json
// inbox.list params -> result
{ "bot_id": "main", "target": { "kind": "group", "group_openid": "GRP_1" }, "limit": 10 }
{ "items": [], "total": 0 }

// inbox.drain params -> result
{ "bot_id": "main", "target": { "kind": "group", "group_openid": "GRP_1" }, "limit": 5 }
{ "items": [], "remaining": 0 }
```

### 6.13 GitHub 无 Token 身份代理（`github.*`）

> **安全红线**：所有 `github.*` 请求与响应均**严禁**包含任何 OAuth token、refresh token 或 installation token。凭据仅保存在宿主加密存储中。

```json
// github.binding_status params -> result
{ "bot_id": "main", "qq_openid": "MEM_1" }
{ "bound": true, "github_login": "example-user", "github_user_id": 12345, "scopes": ["read:user", "repo"] }

// github.start_bind params -> result
{ "bot_id": "main", "qq_openid": "MEM_1", "display_hint": "群聊绑定" }
{ "authorize_url": "https://bot.example.com/oauth/github/start?state=...", "expires_at": "2026-12-07T09:55:00Z", "requires_confirm_code": true }

// github.confirm_code params -> result
{ "bot_id": "main", "qq_openid": "MEM_1", "code": "482913" }
{ "bound": true, "github_login": "example-user", "github_user_id": 12345 }

// github.unbind params -> result
{ "bot_id": "main", "qq_openid": "MEM_1" }
{ "unbound": true }

// github.as_user_action params -> result
{
  "bot_id": "main",
  "qq_openid": "MEM_1",
  "action": {
    "action": "merge_pull_request",
    "owner": "example-user",
    "repo": "kastron",
    "number": 12,
    "merge_method": "squash"
  },
  "confirmation_id": "cfm_01J..."
}
{ "status": 200, "data": { "merged": true, "sha": "..." }, "actor_login": "example-user" }

// github.installation_request params -> result
{
  "owner": "example-user",
  "repo": "kastron",
  "method": "GET",
  "path": "/repos/example-org/example-repo/pulls",
  "query": [["state", "open"], ["per_page", "5"]]
}
{ "status": 200, "data": [] }
```

`GithubUserAction` 全部 12 种动作：
- **只读（`github:read`）**：`get_viewer`、`list_repos`、`get_pull_request`、`get_issue`
- **常规写（`github:write_as_user`）**：`create_issue_comment`、`reply_review_comment`、`add_labels`、`remove_label`、`submit_pr_review`（`event`: `APPROVE` / `REQUEST_CHANGES` / `COMMENT`）
- **高危写（`github:write_as_user` + 二次确认，缺 `confirmation_id` 返回 `-32014`）**：`merge_pull_request`、`close_issue`、`close_pull_request`

### 6.14 GitHub 只读身份与活跃度校验（`github.verify_*`，独立隔离通道）

> **隔离与安全红线**：本通道与主读写 GitHub App 彻底隔离，所需能力为 `github:verify`，所有请求与响应均**严禁**包含任何 OAuth token 或私钥字段。仅 C2C 私聊允许 `display_hint = "c2c"`；群聊、频道与频道私信一律传 `"group"` 强制 6 位数字短码防抢绑。

判定规则（`passed = path_a_passed || path_b_passed`）：
- **路径 A（活跃开发者）**：`public_repos >= public_repos_min`（默认 `1`）且 `recent_pr_count + recent_issue_count >= recent_activity_min`（默认 `2`，即 `> 1`，时间窗 `recent_days = 14`）。
- **路径 B（绑定仓库白名单）**：对生效白名单中任一 `owner/repo` 满足 `starred || pr_count >= 1 || issue_count >= 1`。
- **`pass_reason`（`VerifyPassReason`，`snake_case`）**：`"active_developer"` | `"bound_repo_contributor"` | `"both"` | `"none"`。

```json
// github.verify_start params -> result
{
  "bot_id": "main",
  "qq_openid": "MEM_1",
  "display_hint": "group",
  "scope_id": "group:GRP_1",
  "target_repos": []
}
{
  "mode": "short_code",
  "authorize_url": "https://bot.example.com/oauth/github-verify/start?state=...",
  "expires_at": "2026-12-07T13:15:00Z",
  "require_short_code": true,
  "target_repos_count": 2
}

// github.verify_confirm params -> result (直接返回 GithubVerifyRecord)
{ "bot_id": "main", "qq_openid": "MEM_1", "code": "482913" }
{
  "bot_id": "main",
  "qq_openid": "MEM_1",
  "github_id": 12345,
  "github_login": "example-user",
  "avatar_url": "https://avatars.githubusercontent.com/u/12345",
  "public_repos": 12,
  "recent_days": 14,
  "recent_pr_count": 3,
  "recent_issue_count": 1,
  "path_a_passed": true,
  "path_b_passed": true,
  "passed": true,
  "pass_reason": "both",
  "checked_repos": ["example-org/example-repo"],
  "matched_repos": [{ "repo": "example-org/example-repo", "starred": true, "pr_count": 2, "issue_count": 0 }],
  "verified_at": "2026-12-07T13:10:00Z"
}

// github.verify_status params -> result
{ "bot_id": "main", "qq_openid": "MEM_1" }
{ "verified": true, "record": { "...": "GithubVerifyRecord" } }

// github.verify_repos_list params -> result
{}
{
  "static_repos": ["example-org/example-repo"],
  "dynamic_repos": ["example-org/petit-qqbot"],
  "effective_repos": ["example-org/petit-qqbot", "example-org/example-repo"]
}

// github.verify_repos_add params -> result (source: "manual" | "subscription")
{
  "repo": "example-org/petit-qqbot",
  "source": "subscription",
  "bot_id": "main",
  "added_by": "ADMIN_1"
}
{ "changed": true, "effective_repos": ["example-org/petit-qqbot", "example-org/example-repo"] }

// github.verify_repos_remove params -> result (source: "manual" | "subscription")
{
  "repo": "example-org/petit-qqbot",
  "source": "subscription",
  "bot_id": "main",
  "added_by": "ADMIN_1"
}
{ "changed": true, "effective_repos": ["example-org/example-repo"] }
```

> **白名单写操作管理员 RBAC 鉴权**：`github.verify_repos_add` 与 `github.verify_repos_remove` 为全局只读校验白名单写接口（影响路径 B 准入门槛）。宿主**强制**校验 `bot_id` 与 `added_by` 均非空（去首尾空白），且 `bot_id` 已注册、`added_by` 通过宿主对应 Bot 的管理员 RBAC 校验（`is_admin(bot_id, added_by) == true`）。任一条件不满足一律返回权限拒绝错误（`-32010` / `-32011`），绝不回退为 `plugin_id` 绕过鉴权；Sidecar 的订阅自动同步（`/gh watch`、`/gh unwatch` 与启动 `.on_ready`）亦必须携带原始 `bot_id` 与操作者/创建者 `added_by`，普通用户订阅被宿主拒绝时仅跳过白名单联动而不阻断订阅本身。

## 7. Host → Sidecar 方法清单与 JSON 示例

### 7.1 `event.guard`
```json
// params
{ "guard_id": "anti_spam", "envelope": { "...": "EventEnvelope" } }
// result (action: "allow" | "block")
{ "action": "allow", "reason": null }
```

### 7.2 `event.dispatch`
```json
// params (route_kind: "command" | "interaction" | "fallback" | "observer" | "session")
{
  "route_kind": "command",
  "route_key": "/gh",
  "command_args": "pr view 12",
  "envelope": { "...": "EventEnvelope" }
}
// result (outcome.kind: "handled" | "ignored")
{ "outcome": { "kind": "handled" } }
```

### 7.3 `cron.trigger`
```json
// params
{ "cron_id": "digest", "scheduled_at": "2026-12-07T01:00:00Z" }
// result
{ "ok": true }
```

### 7.4 `http.forward`
```json
// params (path 已剥离 http_mount.prefix；body_base64 为原始字节 Base64)
{
  "method": "POST",
  "path": "/notify",
  "query": "dry=1",
  "headers": { "content-type": "application/json" },
  "body_base64": "eyJvayI6dHJ1ZX0=",
  "remote_addr": "127.0.0.1"
}
// result
{
  "status": 200,
  "headers": { "content-type": "application/json" },
  "body_base64": "eyJhY2siOnRydWV9"
}
```

### 7.5 `webhook.github`
```json
// params (宿主已完成 HMAC-SHA256 验签与 X-GitHub-Delivery 去重)
{
  "delivery_id": "72d3162e-cc78-11e3-81ab-4c9367dc0958",
  "event": "pull_request",
  "installation_id": 123456,
  "received_at": "2026-12-07T09:45:00Z",
  "payload": { "action": "opened" }
}
// result
{ "accepted": true }
```

### 7.6 `host.shutdown`
```json
// params
{ "reason": "host_restart", "grace_period_ms": 5000 }
// result
{ "ack": true }
```

## 8. `plugin.toml` 安全校验规则

- `id`：`^[a-z0-9][a-z0-9_-]{0,47}$`（1~48 字符，小写字母/数字开头）。
- `command`：非空单行，禁止 `..` 父目录穿越。
- `cwd`：可选相对路径，禁止绝对路径（含 `/`、`\` 与 Windows 盘符 `C:`）及 `..` 穿越。
- `http_mount`：若配置了 `[http_mount]`，必须在 `capabilities` 中声明 `"http:mount"`，且 `prefix` 以 `/` 开头、不含 `..` / `.` / `\` / `?` / `#` / 空白字符。
- `limits`：`max_concurrent_dispatches > 0`、`rpc_timeout_ms > 0`、`heartbeat_interval_ms > 0`、`heartbeat_timeout_ms >= heartbeat_interval_ms`。
