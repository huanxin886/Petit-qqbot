# Sidecar 插件开发手册（Rust & Python）

`Hx-qqbot` 通过本机回环双向 WebSocket（JSON-RPC 2.0）与独立 HTTP 二进制通道托管插件子进程。插件可以使用任意语言实现；仓库内置 Rust（`bot-plugin-sdk`）与 Python（`hx-qqbot-sdk`）两套官方 SDK。

完整线格式与全部 23+6 个方法示例见 [`docs/rpc-protocol-v1.md`](./rpc-protocol-v1.md)，卡片视觉规范见 [`docs/design-system.md`](./design-system.md)。

## 1. 插件目录与 `plugin.toml` 清单

宿主启动时扫描 `storage.plugins_dir`（默认 `plugins/`）下的 `*/plugin.toml`：

```text
plugins/
└── my-plugin/
    ├── plugin.toml          # 必填：身份、启动命令、能力白名单与限流
    └── main.py / my-plugin  # 可执行入口
```

### 1.1 `plugin.toml` 字段表

| 字段 | 必填 | 默认值 | 校验与说明 |
| --- | :---: | --- | --- |
| `id` | 是 | — | 全局唯一，严格匹配 `^[a-z0-9][a-z0-9_-]{0,47}$` |
| `name` | 是 | — | 非空单行展示名 |
| `version` | 是 | — | 非空单行版本号（推荐 SemVer） |
| `description` | 否 | `""` | 插件简介 |
| `command` | 是 | — | 可执行文件名或相对路径；**禁止** `..` 父目录穿越与控制字符 |
| `args` | 否 | `[]` | 启动参数数组（禁止 `\0`） |
| `cwd` | 否 | 插件目录 | 相对插件目录的工作目录；**禁止**绝对路径、盘符（`C:`）及 `..` |
| `enabled` | 否 | `true` | 设为 `false` 时宿主跳过拉起 |
| `capabilities` | 否 | `[]` | 最小权限能力白名单，见下节 |
| `bot_filter` | 否 | `[]` | 仅接收指定 `bot_id` 的事件；空表示全 Bot |
| `env_allowlist` | 否 | `[]` | 允许透传的宿主环境变量名（`[A-Za-z_][A-Za-z0-9_]*`，不可覆盖保留 `BOT_*`） |
| `[http_mount]` | 否 | — | 挂载 `/ext/{plugin_id}/{*path}`，需同时声明 `"http:mount"` 能力：`prefix`（以 `/` 开头）、`max_body_bytes`、`require_auth`、`allowed_methods` |
| `[restart]` | 否 | `on_failure` | `mode`（`on_failure`\|`always`\|`never`）、`max_retries`（10）、`initial_backoff_ms`（500）、`max_backoff_ms`（30000） |
| `[limits]` | 否 | 见说明 | `max_concurrent_dispatches`（16）、`rpc_timeout_ms`（10000）、`heartbeat_interval_ms`（15000）、`heartbeat_timeout_ms`（45000，须 `>= interval`）、`max_kv_bytes`（16 MiB）、`max_media_bytes`（20 MiB） |

### 1.2 宿主注入环境变量

子进程默认经 `env_clear()` 清空环境，仅注入以下 6 个保留变量（Windows 额外补齐 `SYSTEMROOT`/`PATHEXT`/`TEMP`/`TMP` 以保障 WinSock 正常初始化）：

- `BOT_PLUGIN_ID`、`BOT_RPC_WS_URL`、`BOT_MEDIA_HTTP_URL`、`BOT_PLUGIN_TOKEN`、`BOT_PLUGIN_DATA_DIR`、`BOT_PLUGIN_TMP_DIR`

> 严禁将 `BOT_PLUGIN_TOKEN` 写入日志、错误卡片或持久化文件；该令牌仅存于内存，每次重启自动轮换。

### 1.3 13 项 `Capability` 能力白名单

未声明的能力在 RPC 调用时会被宿主以 `-32010 (CAPABILITY_DENIED)` 拒绝：

| Capability | 授权范围 |
| --- | --- |
| `qq:send_passive` | 被动回复 `qq.send`（`proactive = false`）与 `qq.interaction_ack` |
| `qq:send_proactive` | 主动推送 `qq.send`（`proactive = true`，计入配额账本） |
| `qq:moderation` | `qq.recall` 与群禁言/全员禁言/入群审批（需 QQ 官方白名单） |
| `qq:guild_manage` | 频道成员禁言 / 频道全员禁言 |
| `media:upload` | `POST BOT_MEDIA_HTTP_URL` 二进制上传与 `media.register_file` |
| `media:public_url` | `media.public_url` 签发短期 HMAC 公网 URL |
| `kv:rw` | 按 `plugin_id` 隔离的 `kv.get` / `kv.set` / `kv.delete` / `kv.list` |
| `cron:register` | 在 `plugin.register` 中注册 5 段定时任务 |
| `http:mount` | 声明 `[http_mount]` 并接收 `http.forward` 转发请求 |
| `session:lock` | `session.acquire` / `session.release` 多轮对话独占锁 |
| `inbox:read` | `inbox.list` / `inbox.drain` 拉取超额待读通知 |
| `github:read` | GitHub 绑定状态查询、发起/确认/解绑、只读 `as_user_action` 与 `installation_request` |
| `github:write_as_user` | 以用户身份执行 GitHub 写操作（高危 `merge`/`close` 须二次确认） |

## 2. Rust 插件快速上手（`bot-plugin-sdk`）

在 workspace 或独立 crate 中引入 `bot-plugin-sdk`、`bot-rpc-schema`、`qq-official-types`：

```rust
#![forbid(unsafe_code)]

use bot_plugin_sdk::{PluginBuilder, PluginRuntime};
use bot_rpc_schema::{CommandRoute, DispatchOutcome};
use qq_official_types::{CardButton, CardSpec, CardTone, InteractionAckCode};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = PluginRuntime::from_env()?;

    let app = PluginBuilder::new()
        .plugin_version("0.1.0")
        .command(
            CommandRoute {
                name: "/hello".to_owned(),
                aliases: vec!["/hi".to_owned()],
                description: "发送问候卡片".to_owned(),
                scopes: vec![],
                priority: 100,
            },
            |client, params| async move {
                let who = params.command_args.unwrap_or_else(|| "world".to_owned());
                let card = CardSpec::builder(format!("Hello, {who}"))
                    .tone(CardTone::Info)
                    .eyebrow("DEMO · GREETING")
                    .badge("ONLINE")
                    .action_row(vec![
                        CardButton::callback("again", "再问候一次", "demo:hello")
                            .primary()
                            .plain_hint("/hello"),
                    ])
                    .build();
                client.reply_card(&params.envelope, card).await?;
                Ok(DispatchOutcome::Handled)
            },
        )
        .interaction_prefix("demo:", "示例按钮回调", |client, params| async move {
            if let Some(iid) = params.envelope.interaction_id.as_deref() {
                // QQ 要求尽快确认互动回调，避免按钮一直转圈
                client.ack_interaction(&params.envelope.bot_id, iid, InteractionAckCode::Success).await?;
            }
            client.reply_text(&params.envelope, "已收到按钮回调").await?;
            Ok(DispatchOutcome::Handled)
        })
        .build();

    let summary = runtime.run(app).await?;
    eprintln!("stopped: graceful={}", summary.graceful);
    Ok(())
}
```

完整生产级 Rust 示例见 [`plugins/github/`](../plugins/github/)（含 SQLite WAL、短 ID、`http.forward` HMAC 验签、ETag 轮询与高危二次确认）。

## 3. Python 插件快速上手（`hx-qqbot-sdk`）

要求 Python ≥ 3.11。本地开发可先安装 SDK：

```powershell
uv pip install -e sdks/python
# 或使用 pip
pip install -e sdks/python
```

编写 `plugins/hello-py/plugin.toml`（注意 `command = "python"`、`args = ["main.py"]`）与 `main.py`：

```python
from hx_qqbot_sdk import (
    CardBuilder,
    CardButton,
    CardTone,
    DispatchOutcome,
    EventDispatchParams,
    HostClient,
    InteractionAckCode,
    PluginApp,
)

app = PluginApp(plugin_version="0.1.0")


@app.command("/hello", aliases=["/hi"], description="发送问候卡片")
async def on_hello(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
    who = (params.command_args or "world").strip()
    card = (
        CardBuilder(f"Hello, {who}")
        .tone(CardTone.INFO)
        .eyebrow("DEMO · PYTHON")
        .badge("ONLINE")
        .action_row([
            CardButton.callback("again", "再问候一次", "demo:hello")
            .primary()
            .plain_hint("/hello"),
        ])
        .build()
    )
    await client.reply_card(params.envelope, card)
    return DispatchOutcome.handled()


@app.interaction("demo:", description="示例按钮回调")
async def on_button(client: HostClient, params: EventDispatchParams) -> DispatchOutcome:
    env = params.envelope
    if env.interaction_id:
        await client.ack_interaction(env.bot_id, env.interaction_id, InteractionAckCode.SUCCESS)
    await client.reply_text(env, "已收到按钮回调")
    return DispatchOutcome.handled()


if __name__ == "__main__":
    app.run_forever()
```

完整 Python 示例见 [`plugins/utility-py/`](../plugins/utility-py/)（含亮/暗双主题 SVG 与 2x Retina PNG 卡片图渲染器）。

## 4. 五层路由与冲突规则

| 层级 | 注册方法（Rust / Python） | 执行语义 |
| --- | --- | --- |
| 1. Guard | `.guard(...)` / `@app.guard(priority=...)` | 按 `priority` 升序；200ms 短超时；返回 `block` 中断分发 |
| 2. Session | `client.acquire_session(...)` | 独占当前 `(bot_id, target, actor)` 后续消息；`/cancel` 逃生 |
| 3. Command / Interaction | `.command(...)` / `@app.command(...)`、`.interaction_prefix(...)` / `@app.interaction(...)` | 精确指令+别名、最长互动前缀；跨插件冲突返回 `-32016 ROUTE_CONFLICT` |
| 4. Fallback | `.fallback(...)` / `@app.fallback(...)` | 未命中指令/互动时承接（常与 `session.acquire` 配合处理多轮回复） |
| 5. Observer | `.observer(...)` / `@app.observer(...)` | 并发只读旁路（审计、指标、日志） |

## 5. 大厂风卡片 `CardBuilder` 最佳实践

1. **优先发 `CardSpec`，不要手拼原始 Markdown**：`RenderMode::Auto` 会自动按 `NativeMarkdown → TemplateMarkdown → PlainText` 降级。
2. **保持单测校验**：在单元测试中对每张卡片调用 `card.validate_enterprise()`，确保返回空告警列表：
   - 单卡 `Primary`（`style = 4`）≤ 1 个；
   - 每行按钮 1~3 个（QQ 协议硬限 5×5，禁空行、禁空 `id`/`label`）；
   - 按钮文案 ≤ 16 字符；元数据 `fields` ≤ 8 项。
3. **为关键 `Callback` 按钮补充 `plain_hint`**：无 Markdown 权限降级为纯文本时，用户仍能看到等效文本指令（如 `/gh approve #r1`）。
4. **不可信文本默认转义**：保持 `escape_body = true`（默认值），仅对完全受控的静态排版使用 `body_markdown_raw`。
5. **高危按钮双重保护**：客户端层设 `ButtonPermission::specify_users([actor])`，服务端回调内**必须**再次核对 `envelope.actor_openid`。

## 6. 富媒体上传与签名外链

大体积图片/视频/语音**禁止**经 WebSocket JSON Base64 传输，请走宿主内部 HTTP 通道：

1. **上传二进制字节**（需 `media:upload`）：调用 `client.upload_media_bytes(file_type, filename, content_type, data)`。SDK 会向 `BOT_MEDIA_HTTP_URL` 发送 `POST` 请求并自动携带：
   - `Authorization: Bearer <BOT_PLUGIN_TOKEN>`
   - `Content-Type`（须命中宿主白名单：png/jpg/webp/gif/mp4/silk/pdf/txt）
   - `X-Plugin-Id`、`X-Media-File-Type`（`1`=Image、`2`=Video、`3`=Voice、`4`=File）、`X-Media-Filename`
   - 若文件已落盘在 `BOT_PLUGIN_DATA_DIR` 或 `BOT_PLUGIN_TMP_DIR` 内，也可调用 `media.register_file` 登记（宿主做 `canonicalize` 防越界）。
2. **两种发送路径**：
   - **直接发富媒体消息**（`MessageBody::Media { media_id, caption }`）：宿主按 `(bot_id, target_key, sha256)` 复用 `file_info` 缓存，且 `msg_type = 7` 自动补单空格 `content = " "`。
   - **内嵌到 Markdown 卡片图**（需 `media:public_url`）：调用 `client.media_public_url(media_id, ttl_seconds)` 获取短期 HMAC 签名 URL，填入 `CardImage { alt, url, width_px, height_px }`。

## 7. 本地签名回放联调（`hx-qqbot-cli replay`）

无需公网域名即可在本地端到端调试 Ed25519 验签与插件指令路由：

```powershell
# 1. 校验配置文件（输出脱敏摘要）
cargo run --bin hx-qqbot-cli -- validate-config --config config/bot.toml

# 2. 启动宿主（另一个终端）
$env:HX_QQBOT_MASTER_KEY = (cargo run -q --bin hx-qqbot-cli -- gen-key)
$env:HX_QQBOT__ADMIN_TOKEN = "dev-admin-token"
cargo run --bin hx-qqbot-host -- --config config/bot.toml

# 3. 模拟 op=13 Webhook 回调验签握手
cargo run --bin hx-qqbot-cli -- replay `
  --url http://127.0.0.1:8080/webhook/qq/main `
  --app-id 10203040 `
  --secret your_app_secret `
  --kind verify

# 4. 模拟群聊 @ 指令（自动生成 X-Signature-Ed25519 / Timestamp / X-Bot-Appid）
cargo run --bin hx-qqbot-cli -- replay `
  --url http://127.0.0.1:8080/webhook/qq/main `
  --app-id 10203040 `
  --secret your_app_secret `
  --kind group-at `
  --group GRP_TEST_1 `
  --user USER_TEST_1 `
  --text "/hello Hx-qqbot"

# 5. 模拟按钮互动回调
cargo run --bin hx-qqbot-cli -- replay `
  --url http://127.0.0.1:8080/webhook/qq/main `
  --app-id 10203040 `
  --secret your_app_secret `
  --kind interaction `
  --group GRP_TEST_1 `
  --user USER_TEST_1 `
  --data "demo:hello"
```

## 8. 优雅停机要求

宿主停机或管理员执行 `/admin/plugins/{id}/reload` 时，会下发 `host.shutdown { reason, grace_period_ms }`。官方 Rust 与 Python SDK 均已内置处理：

1. 立即回复 `{"ack": true}`；
2. 保持读通道继续接收 `RpcFrame::Response` 帧（对排空期新入站请求直接返回 `-32000 shutting down`），在 `grace_period_ms` 内等待在途任务排空；
3. 排空完成后发送 WebSocket Close 帧并以状态码 `0` 退出。

自定义语言 SDK 务必遵守相同顺序，避免在途消息被宿主强制终止。
