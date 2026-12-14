# Petit-qqbot

基于 Rust（Edition 2024，`#![forbid(unsafe_code)]`，MSRV 1.85）构建的 QQ 官方 Bot 多机器人宿主与多语言 Sidecar 插件平台，内置 **星布喵小助手（`plugins/petit-planet`）**、GitHub 协作推送插件（`plugins/github`）与实用工具插件（`plugins/utility-py`）。

## 核心特性

- **星布喵小助手（`plugins/petit-planet`）**：面向《星布谷地》的中文 Sidecar 插件，支持繁星档案馆图鉴、官方公告与活动订阅、实时兑换码、2x 磨砂玻璃星球名片（支持指定 UID 查询）、实时便笺、好星友市集行情、米游社私聊扫码登录与签到管理。
- **零框架 QQ 协议层**：`qq-official-types` 与 `qq-official-client` 不依赖任何 Web 框架，覆盖 34 类官方事件 + `Unknown` 兜底、RFC 8032 `verify_strict` Webhook 验签、Singleflight `AccessToken` 自动续期、群聊大文件分片上传与 OpenAPI v2 REST 客户端。
- **物理隔离的 Sidecar 架构**：内置 `crates/kastron` 公网 HTTP 网关（开箱独立编译，无需外部路径依赖）；插件控制面（双向 WebSocket JSON-RPC 2.0）与大文件二进制上传通道独立监听 `127.0.0.1:0`，配合 `env_clear()` 与 13 项 `Capability` 白名单隔离运行。
- **双语言 SDK 与丰富内置能力**：
  - Rust SDK（`bot-plugin-sdk`）+ `plugins/github`（三通道监控、短 ID `#rN`、分类发版卡片渲染、只读活跃度校验与入群守卫）；
  - Python SDK（`hx-qqbot-sdk`）+ `plugins/petit-planet` + `plugins/utility-py`（离线一言、探活与双主题卡片图渲染）；
  - 宿主内置群聊外链/广告守卫（`content_guard`）、RBAC 四级权限与指令级限流、GitHub Release APK 自动分片推送（`release_push`）；
  - `web/` 提供零依赖 Cloudflare Workers 前后端分离 OAuth 验证前端。
- **克制精密风 Design System & 配额护栏**：统一 `CardSpec` 支持 `NativeMarkdown → TemplateMarkdown → PlainText` 三级自动降级；SQLite WAL 单写者管理被动 `msg_seq`、主动配额账本、270s 被动借道回复与超额收件箱（`inbox`）。

## 架构简图

```mermaid
flowchart LR
    QQ["QQ 官方 Webhook / OpenAPI"] <--> GW["hx-qqbot-host (Kastron)"]
    GH["GitHub App / OAuth / Webhook"] <--> GW
    GW <--> Core["bot-core / bot-identity-github / SQLite WAL"]
    Core <-->|"127.0.0.1:0 WS JSON-RPC 2.0"| RustP["plugins/github (Rust)"]
    Core <-->|"127.0.0.1:0 WS JSON-RPC 2.0"| PetitP["plugins/petit-planet (Python)"]
    Core <-->|"127.0.0.1:0 WS JSON-RPC 2.0"| UtilP["plugins/utility-py (Python)"]
    RustP & PetitP & UtilP -->|"127.0.0.1:0 HTTP Bearer"| Media["内部富媒体通道"]
    Media --> Core
```

详细架构与安全时序见 [`docs/architecture.md`](./docs/architecture.md)。

## 快速开始

### 前置依赖

- Rust **≥ 1.85**（支持 Edition 2024）
- 如需运行 Python Sidecar 插件（如星布喵小助手 `petit-planet`、`utility-py`）：Python **≥ 3.11**（`websockets>=13`、`httpx>=0.27`、`pillow>=10.0`、`segno>=1.6`）

### 1. 编译宿主、CLI 与内置 GitHub 插件

```powershell
# Windows PowerShell 7 建议关闭增量编译以节省磁盘空间
$env:CARGO_INCREMENTAL = "0"
cargo build --release --bin hx-qqbot-host --bin hx-qqbot-cli --bin hx-plugin-github

# 将 target/release 加入 PATH（或修改 plugins/github/plugin.toml 中的 command 路径）
$env:PATH = "$PWD\target\release;$env:PATH"
```

### 2. 启用星布喵小助手插件（可选）

安装 Python SDK 与插件依赖，并将 `plugins/petit-planet/plugin.toml` 中的 `enabled` 改为 `true`：

```bash
pip install ./sdks/python -r plugins/petit-planet/requirements.txt
```

### 3. 准备配置与密钥

```powershell
Copy-Item config/bot.example.toml config/bot.toml
# 编辑 config/bot.toml 填写 app_id、public_base_url 等非敏感项

# 生成 32 字节主密钥（用于 ChaCha20-Poly1305 加密托管凭据）
$env:HX_QQBOT_MASTER_KEY = (cargo run -q --bin hx-qqbot-cli -- gen-key)
$env:HX_QQBOT__ADMIN_TOKEN = "replace-with-strong-random-token"
$env:HX_QQBOT_BOT_MAIN_SECRET = "replace-with-your-qq-bot-secret"

# 校验配置（输出自动脱敏）
cargo run --bin hx-qqbot-cli -- validate-config --config config/bot.toml
```

### 4. 启动宿主

```powershell
cargo run --bin hx-qqbot-host -- --config config/bot.toml
```

## Docker 一键构建与运行

已内联 `crates/kastron`，克隆后可直接构建，无需额外本地依赖目录：

```bash
# 1. with-python 镜像（含 Rust 宿主 + CLI + petit-planet 星布喵小助手 + github + utility-py）
docker build -f infra/Dockerfile --target with-python -t petit-qqbot:with-python .

# 2. slim 镜像（仅 Rust 宿主 + CLI + plugins/github）
docker build -f infra/Dockerfile --target slim -t petit-qqbot:slim .
```

使用 Docker Compose（默认仅绑定 `127.0.0.1:8080:8080`，只读根文件系统，Linux 需确保 `data/` 对 UID `10001` 可写）：

```bash
docker compose -f infra/docker-compose.yml up -d --build
```

## 本地签名回放与 HTML 预览

```powershell
# 模拟 op=13 回调验签握手
cargo run --bin hx-qqbot-cli -- replay `
  --url http://127.0.0.1:8080/webhook/qq/main `
  --app-id 102000000 --secret your_app_secret --kind verify

# 模拟群聊 @ 指令
cargo run --bin hx-qqbot-cli -- replay `
  --url http://127.0.0.1:8080/webhook/qq/main `
  --app-id 102000000 --secret your_app_secret `
  --kind group-at --group GRP_1 --user USER_1 --text "/help"

# 离线导出双主题 HTML 预览页
cargo run --bin hx-qqbot-cli -- export-preview --out preview
```

## 安全红线

- **零明文令牌出宿主**：托管凭据以 `ChaCha20-Poly1305`（`enc:v1`）加密存储于宿主 SQLite；米游社扫码与绑定强制仅限好友私聊窗口，防群内误扫泄密。
- **最小权限与内存清零**：全局 `#![forbid(unsafe_code)]`；密钥持有于 `Zeroizing`，`Debug`/`Display`/`Serialize` 严格脱敏；Sidecar 启动执行 `env_clear()` 并逐次校验 `Capability`。
- **严禁裸露公网**：内部 WS Broker 与媒体上传端口仅绑 `127.0.0.1:0`；公网端口仅建议监听 `127.0.0.1:8080` 并由前置 HTTPS 反代转发。

## 目录结构

```text
Petit-qqbot/
├── crates/
│   ├── kastron/               # 内联安全优先 HTTP API 网关库
│   ├── qq-official-types/     # 零框架 QQ OpenAPI v2 类型、事件与 CardSpec Design System
│   ├── qq-official-client/    # Ed25519 验签、Singleflight TokenManager 与 REST v2 客户端
│   ├── bot-rpc-schema/        # JSON-RPC 2.0 帧、plugin.toml 清单、Capability 与方法 Schema
│   ├── bot-plugin-sdk/        # Rust Sidecar 插件 SDK
│   ├── bot-core/              # 配置、AEAD 加密、SQLite WAL、五层路由、发信管线、媒体与 Cron
│   ├── bot-supervisor/        # Sidecar 子进程隔离托管、心跳、退避重启与进程树回收
│   ├── bot-identity-github/   # GitHub 身份代理、双密钥 Webhook 验签与双主题 HTML 页
│   ├── bot-host/              # Kastron 公网网关、外链守卫、发版推送与隔离回环 Broker
│   └── bot-cli/               # replay / validate-config / export-preview / gen-key / admin
├── sdks/python/               # Python Sidecar SDK (`hx-qqbot-sdk`)
├── plugins/
│   ├── petit-planet/          # 星布喵小助手（《星布谷地》全中文 Sidecar 插件）
│   ├── github/                # Rust GitHub 托管插件 (`hx-plugin-github`)
│   └── utility-py/            # Python 实用插件（离线一言、探活、卡片渲染）
├── web/                       # Cloudflare Workers 前后端分离 OAuth 验证前端
├── config/                    # 配置示例 (`bot.example.toml`)
├── infra/                     # Dockerfile (`slim` / `with-python`) 与 docker-compose.yml
├── scripts/                   # 运维与自测辅助脚本
└── docs/                      # 架构、RPC 协议、平台菜单配置与插件开发文档
```

## 文档导航

- [`docs/architecture.md`](./docs/architecture.md) — 总体架构、GitHub 安全时序、Crate 职责与 QQ 实测约束
- [`docs/qq-platform-setup.md`](./docs/qq-platform-setup.md) — QQ 开放平台菜单、指令面板填写指南
- [`docs/github-verify-and-join-gate.md`](./docs/github-verify-and-join-gate.md) — 只读 GitHub 身份校验与入群守卫配置手册
- [`docs/rpc-protocol-v1.md`](./docs/rpc-protocol-v1.md) — Sidecar JSON-RPC 2.0 协议规范 v1.0
- [`docs/plugin-development.md`](./docs/plugin-development.md) — Rust & Python 插件开发手册、能力表与本地回放联调
- [`docs/design-system.md`](./docs/design-system.md) — 亮/暗双主题色板、五段式卡片排版与按钮分级规范

## 许可证

本项目采用 **MIT** 或 **Apache-2.0** 双许可证授权，你可以任选其一使用：

- [LICENSE-MIT](./LICENSE-MIT)
- [LICENSE-APACHE](./LICENSE-APACHE)
