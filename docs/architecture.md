# Hx-qqbot 架构文档

`Hx-qqbot` 是一个基于 Rust（Edition 2024，`#![forbid(unsafe_code)]`，MSRV 1.85）构建的 QQ 官方 Bot 多机器人宿主与多语言 Sidecar 插件平台。公网 HTTP 网关基于同级本地框架 `kastron`（`../kerno`），底层的 QQ 协议类型与 REST 客户端保持零框架耦合，可独立复用。

## 1. 系统总体架构

公网入口与内部插件控制面在网络层**物理隔离**：

- **公网端口**（默认 `127.0.0.1:8080`，前置 Caddy / OpenResty 终结 HTTPS）：仅暴露 `/health`、`/webhook/qq/{bot_id}`、`/webhook/github`、`/oauth/github/*`、`/media/{media_id}`、`/ext/{plugin_id}/{*path}` 及受 Bearer 保护的 `/admin/*`。
- **内部回环端口**（两个独立 `TcpListener::bind("127.0.0.1:0")`）：分别承载 Sidecar 双向 WebSocket JSON-RPC 2.0 Broker 与二进制富媒体上传接口 `POST /internal/media`，绝不挂载在公网 Kastron 路由树上。

```mermaid
flowchart LR
    subgraph External["外部平台与调用方"]
        QQ["QQ 官方 OpenAPI / Webhook"]
        GH["GitHub App / OAuth / Webhook"]
        Proxy["HTTPS 反代 (Caddy / OpenResty)"]
        Admin["运维客户端 / hx-qqbot-cli"]
    end

    subgraph Host["hx-qqbot-host (Kastron 0.1)"]
        GW["公网 HTTP 网关"]
        Queue["有界异步事件队列"]
        Core["bot-core (Router / SendPipeline / Quota / Media / Cron)"]
        ID["bot-identity-github (OAuth / 加密令牌库 / HTML 页)"]
        Sup["bot-supervisor (env_clear / 退避重启 / 进程树回收)"]
        DB[("SQLite WAL\n单写者 + 只读池")]
        Broker["内部 WS RPC Broker\n(127.0.0.1:0)"]
        MediaHTTP["内部媒体上传 HTTP\n(127.0.0.1:0)"]
    end

    subgraph Sidecars["隔离 Sidecar 子进程"]
        GHPlug["plugins/github\n(hx-plugin-github, Rust)"]
        PYPlug["plugins/utility-py\n(Python 3.11+ / hx-qqbot-sdk)"]
        Custom["自定义多语言插件"]
    end

    QQ --> Proxy
    GH --> Proxy
    Admin --> Proxy
    Proxy --> GW
    GW -->|"op=13 即时验签 / op=0 立即 ACK (op=12)"| Queue
    Queue --> Core
    GW --> ID
    Core <--> DB
    ID <--> DB
    Core -->|"qq-official-client"| QQ
    ID -->|"受控代理 (零明文出宿主)"| GH
    Core <--> Broker
    Sup -.->|"拉起 / 心跳 / host.shutdown"| Sidecars
    Broker <-->|"JSON-RPC 2.0"| GHPlug
    Broker <-->|"JSON-RPC 2.0"| PYPlug
    Broker <-->|"JSON-RPC 2.0"| Custom
    Sidecars -->|"POST Bearer 二进制"| MediaHTTP
    MediaHTTP --> Core
```

## 2. GitHub 双向身份代理与安全时序

插件进程永远拿不到 GitHub OAuth `access_token`、`refresh_token` 或 GitHub App 私钥。明文凭据在宿主侧由 `SecretCipher`（`ChaCha20Poly1305` + `getrandom` 12B 随机 nonce，`enc:v1:<nonce_hex>:<ct_hex>`）加密落盘，并在 `Drop` 时清零内存。

### 2.1 群聊 6 位短码防抢绑与高危操作二次确认

```mermaid
sequenceDiagram
    participant U as QQ 用户 (USER_A)
    participant QQ as QQ 官方平台
    participant H as hx-qqbot-host
    participant ID as bot-identity-github
    participant P as plugins/github (Sidecar)
    participant GH as GitHub REST / OAuth

    U->>QQ: /gh bind (群聊)
    QQ->>H: POST /webhook/qq/{bot_id} (Ed25519)
    H-->>QQ: HTTP 200 {"op":12,"d":0}
    H->>P: event.dispatch (/gh bind)
    P->>H: github.start_bind (bot_id, qq_openid)
    H->>ID: 生成 state + 授权链接
    ID-->>P: authorize_url (requires_confirm_code=true)
    P->>H: qq.send (授权引导卡)

    U->>H: 浏览器打开 authorize_url 完成 OAuth
    H->>GH: code 换取 OAuth token
    GH-->>H: access_token / refresh_token
    H->>ID: ChaCha20-Poly1305 加密落库 + 生成 6 位 CSPRNG 短码 (仅存 SHA-256)
    H-->>U: 返回 6 格短码 HTML 页 (5min TTL)

    U->>QQ: /gh confirm 482913
    P->>H: github.confirm_code (qq_openid, code)
    H->>ID: 常量时间哈希比对 (错误 5 次作废) -> 绑定 USER_A
    ID-->>P: {bound: true, github_login}

    U->>QQ: /gh merge #r1 squash
    P->>H: github.as_user_action (MergePullRequest, confirmation_id=null)
    H-->>P: -32014 CONFIRMATION_REQUIRED (confirmation_token + summary)
    P->>H: qq.send (Danger 二次确认卡, SpecifyUsers=[USER_A])

    Note over U,P: 若他人 USER_B 抢点按钮，插件服务端校验 actor_openid 不匹配，直接 ack NoPermission

    U->>QQ: 点击「确认执行」 (gh:confirm:token)
    P->>H: qq.interaction_ack (Success)
    P->>H: github.as_user_action (MergePullRequest, confirmation_id=token)
    H->>ID: 校验令牌指纹 -> 解密/续期 token -> 调 GitHub API -> 写 audit_logs
    ID->>GH: PUT /repos/owner/repo/pulls/12/merge
    GH-->>ID: 200 OK
    ID-->>P: {status: 200, data, actor_login} (零 token)
    P->>H: qq.send (完成提示卡)
```

## 3. Workspace Crate 与扩展目录职责

### 3.1 Rust Workspace（10 个成员）

| 路径 | Crate / 二进制名 | 耦合 `kastron` | 核心职责 |
| --- | --- | :---: | --- |
| `crates/qq-official-types` | `qq-official-types` | 否 | 零框架 QQ OpenAPI v2 强类型模型、Webhook Opcode（`0/12/13`）、按 5 个 Cargo feature 拆分的 34 类 `QqEvent` + `Unknown` 兜底、`KeyboardPayload` 5×5 校验、大厂风 `CardSpec`/`CardBuilder` 与三级渲染降级 |
| `crates/qq-official-client` | `qq-official-client` | 否 | Ed25519 Webhook 严格验签（RFC 8032 `verify_strict`、32B seed 补齐、`Zeroizing`）、`TokenManager` singleflight 续期、`QqClient` OpenAPI v2 异步客户端与业务错误分类 |
| `crates/bot-rpc-schema` | `bot-rpc-schema` | 否 | 6 项 `BOT_*` 环境变量常量、JSON-RPC 2.0 帧与 `-32010..-32016` 扩展错误码、`PluginManifest`（`plugin.toml` 防穿越校验）、13 项 `Capability`、23+6 方法契约、无 token `GithubUserAction`、`EventEnvelope` |
| `crates/bot-plugin-sdk` | `bot-plugin-sdk` | 否 | Rust Sidecar SDK：`PluginRuntime`、`PluginBuilder`（8 类注册）、线程安全 `HostClient`（并发 WS RPC、超时、自动心跳、HTTP 二进制媒体上传）与 `host.shutdown` 排空退出 |
| `crates/bot-core` | `bot-core` | 否 | `HostConfig`（`toml` + `deny_unknown_fields` + `HX_QQBOT__*` 覆盖）、`SecretCipher` / `HmacSigner`、SQLite WAL（单写者 OS 线程 + 只读连接池，14 张表迁移）、五层 `EventRouter`、`SendPipeline`（被动 `msg_seq`、主动配额账本、摘要缓冲、三级降级、待读收件箱）、`MediaService`、`CronScheduler` |
| `crates/bot-supervisor` | `bot-supervisor` | 否 | 扫描 `plugins/*/plugin.toml`、`env_clear()` 隔离、每次启动签发 32B 内存令牌 `hxpt_<64hex>`、固定内存上限 stdout/stderr 环形日志收集、指数退避重启与熔断、心跳巡检、优雅停机及 Windows 零 `unsafe` 进程树回收 |
| `crates/bot-identity-github` | `bot-identity-github` | 否 | 双密钥 GitHub Webhook 验签、私聊直绑 / 群聊 6 位短码防抢绑、12 种 `GithubUserAction` 代理与高危 5min 确认、`refresh_token` 自动轮换、白名单 `installation_request`、5 个零外链 CDN 双主题 HTML 页面（绑定引导/短码/成功/错误/QQ 卡片预览画廊） |
| `crates/bot-host` | `bot-host` (`hx-qqbot-host`) | 是 | 公网 Kastron 0.1 HTTP 网关、受 `admin` 保护的控制面 API 与 OpenAPI、隔离回环 WS Broker 与 `/internal/media`、内置管理指令、事件分发 Worker、定时清理与优雅停机 |
| `crates/bot-cli` | `bot-cli` (`hx-qqbot-cli`) | 否 | 本地运维与联调工具：Ed25519 Webhook 签名回放 `replay`、`validate-config`、`export-preview`（离线导出 5 个 HTML 预览页 + 导航）、`gen-key`、`admin` |
| `plugins/github` | `hx-plugin-github` | 否 | 托管 Rust Sidecar 插件：专属 `github.db`（WAL）、短 ID（`#r1`…）映射、三通道监控（App Webhook / 单仓手工 HMAC Webhook / 公开仓 ETag 轮询）、`/gh`（`/github`）指令与 `gh:` 按钮交互 |

### 3.2 Python SDK 与示范插件

| 路径 | 包 / 插件名 | 运行要求 | 核心职责 |
| --- | --- | --- | --- |
| `sdks/python/` | `hx-qqbot-sdk` (`hx_qqbot_sdk`) | Python ≥ 3.11、`websockets>=13`、`httpx>=0.27` | 与 `bot-rpc-schema` 线格式 100% 对齐的异步 Python Sidecar SDK：`PluginApp` 装饰器、`HostClient`、`CardBuilder`、先 ACK 后排空的 `host.shutdown` 退出 |
| `plugins/utility-py/` | `utility-py` (`hx-plugin-utility-py`) | 可选 `pillow>=10.0` | Python Sidecar 示范插件：`/hitokoto`（一言 + 换一条回调）、`/api-status`（KV 延迟对比）、`/card`（Linear/GitHub 风格双主题 SVG / 2x Retina PNG 卡片图渲染，演示 `upload_media_bytes` 与 `media_public_url` 双路径） |

## 4. 五层事件路由与并发模型

宿主收到 `op = 0` Dispatch 事件后先幂等去重 `(bot_id, event_id)`，投递至有界异步队列并立即回复 HTTP 200 `{"op": 12, "d": 0}`（避免触发 QQ 3 秒回调超时）。Worker 按以下顺序路由：

1. **内置基础/管理指令**：`/help`、`/status`、`/plugin list|start|stop|reload|info`、`/quota`、`/inbox`、`/cancel`（管理指令校验 RBAC；`/gh` / `/github` 优先交 `github` Sidecar，未加载时由宿主内置绑定指令兜底）。
2. **Layer 1 — `Guard`（前置守卫）**：按 `priority` 升序执行，`guard_timeout_ms`（默认 200ms）短超时保护，支持 `fail_open` / `fail_closed` 策略；任一守卫返回 `block` 即终止后续路由。
3. **Layer 2 — `SessionLease`（独占多轮会话）**：命中有活跃租约的会话键时直接交租约持有插件（如 `github` 的 120s 快速回复）；用户发送 `/cancel` 可随时逃生释放。
4. **Layer 3 — 独占 `Interaction` / `Command`**：互动回调按 `button_data` **最长前缀优先**；文本指令剥离 `<@!id>` 提及后精确匹配主指令名与别名。跨插件冲突在 `plugin.register` 阶段即以 `ROUTE_CONFLICT (-32016)` 拒绝。
5. **Layer 4 — `Fallback`（兜底处理器）**：未命中指令与互动路由时交付兜底处理器。
6. **Layer 5 — `Observer`（只读旁路观察者）**：并发通知审计/统计类观察者，不互斥消费事件。

## 5. 安全边界清单

- **内存安全**：workspace 全局 `unsafe_code = "forbid"`，Edition 2024 下禁止 `std::env::set_var` 等不安全调用。
- **敏感信息零泄露**：`SecretString`、`TokenManager`、Ed25519 32B seed、`SecretCipher` 密钥均使用 `zeroize::Zeroizing` 并在 `Debug`/`Display`/`Serialize` 中脱敏；群聊创建单仓手工 Webhook 不回显明文 secret，仅输出 SHA-256 指纹前缀。
- **进程与路径隔离**：Sidecar 启动执行 `env_clear()`，仅注入 6 个保留 `BOT_*` 变量（禁止 `env_allowlist` 覆盖）与白名单变量；`PluginManifest::validate()` 拦截 `..`、绝对路径与 Windows 盘符穿越；`MediaService` 对本地文件登记做双端 `canonicalize` 防符号链接逃逸。
- **最小权限能力白名单**：Sidecar 每次 RPC 调用均校验 `plugin.toml` 声明的 13 项 `Capability`（缺失返回 `-32010`）及单插件令牌桶限流（超限返回 `-32012`）。
- **防 SSRF 与防 XSS**：公开仓 ETag 轮询与 `utility-py` 外部请求均校验 URL 协议/私网地址；`installation_request` 仅放行 `/repos/`、`/orgs/` 相对路径；所有 HTML 页面零外链 CDN 并附带 `Content-Security-Policy`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Cache-Control: no-store`。
- **HTTP 媒体防嗅探**：`GET /media/{media_id}` 校验 `?exp=...&sig=...` HMAC 常量时间签名与 `Content-Type` 白名单，强制附加 `X-Content-Type-Options: nosniff` 与 `Content-Security-Policy: default-src 'none'`。

## 6. QQ 官方协议实测约束

以下约束来自官方规范与实测经验，已固化在 `qq-official-types`、`qq-official-client` 与 `bot-core` 中：

- **Webhook 3 秒超时**：验签与去重后必须先回 `{"op": 12, "d": 0}`，业务处理全部异步化。
- **Ed25519 种子派生**：`app_secret` 不足 32 字节时循环拼接截断至 32 字节；≥ 32 字节取前 32 字节；验签采用 `verify_strict` 防止延展攻击。
- **REST 请求头**：同时附带 `Authorization: QQBot <access_token>` 与 `X-Union-Appid: <app_id>`。
- **AccessToken 容错**：`expires_in` 同时兼容整数 `7200` 与字符串 `"7200"`；显式拦截 HTTP 200 但 body 含非零 `code` 的错误响应；提前 90s singleflight 续期。
- **成功码与链路追踪**：HTTP `200` / `202` / `204` 均视为成功；大小写不敏感提取 `X-Tps-trace-Id` 写入 `QqApiError.trace_id`。
- **富媒体发信**：`POST /v2/*/files` 默认 `srv_send_msg = false` 先换取 `file_info` 缓存；发送 `msg_type = 7` 且未提供文字说明时自动补 `content = " "` 防止接口校验拒绝。
- **主动消息配额**：群聊 / C2C 默认每月 4 条主动消息，超额由 `SendPipeline` 转入 `pending_notifications` 待读收件箱，用户发消息后通过 `/inbox` 或 `/gh inbox` 在被动回复窗口内拉取。
- **被动 `msg_seq`**：同一 `msg_id` 5 分钟内多次被动回复必须递增 `msg_seq`，由 SQLite `msg_seq_counters` 原子分配。
- **Markdown 多端空行**：QQ 客户端会折叠连续换行，段间统一插入零宽空格 `\u{200B}`；Inline Keyboard 硬限 ≤ 5 行 × ≤ 5 键。
