# GitHub 只读身份校验与新成员入群守卫使用指南

本文档说明如何配置与使用 `Hx-qqbot` 的 **只读 GitHub 开发者身份校验（`[github_verify]`）**、**指定 PR / Issue / Star 校验仓库绑定**，以及 **新成员入群自动禁言 / 专属直连验证 / 通过自动解禁欢迎 / 超时移出（`[github_verify.join_gate]`）**。

---

## 1. 校验判定规则一览

校验通道与主读写 `[github]` 插件完全隔离，默认仅申请最小只读权限 `read:user`，OAuth 临时令牌仅在回调内存短暂使用后即刻销毁，**绝不落盘、绝不打印日志**。

用户授权后，满足以下 **路径 A** 或 **路径 B** 中的**任意一条**即判定通过：

| 校验路径 | 判定条件 | 涉及配置项 |
| :--- | :--- | :--- |
| **路径 A · 活跃开发者** | 公开仓库数 `>= public_repos_min`（默认 `1`）**且** 近 `recent_days` 天（默认 `14` 天）全网公开 PR + Issue 总数 `>= recent_activity_min`（默认 `2`） | `public_repos_min`、`recent_days`、`recent_activity_min` |
| **路径 B · 指定仓库互动** | 对绑定白名单中的**任意 1 个仓库**满足以下任一项即可：<br>1. 点过 **Star**（`GET /user/starred/{owner}/{repo}`）<br>2. 提交过 **≥ 1 个公开 PR**<br>3. 提交过 **≥ 1 个公开 Issue** | `target_repos`（静态）+ `github_verify_repos` 表（动态），合并去重后最多检查 `max_checked_repos` 个（默认 `20`） |

> **关于「校验是否关注指定 GitHub 用户（Follow）」的说明**：
> 当前版本**暂未内置**校验「关注某 GitHub 用户（`GET /user/following/{username}`）」的规则，路径 B 目前仅校验指定仓库的 **Star / 公开 PR / 公开 Issue**。如后续有强需求，可在 `[github_verify]` 扩展 `target_follow_users` 字段并搭配 GitHub App 的 `Followers: Read-only` 权限接入。

> **关于检测 Star 的 GitHub App 权限提醒**：
> 若希望用户仅靠给指定仓库点 Star 就能通过路径 B，请确认你的只读校验 GitHub App（如 `Iv23liOOFGbDr1iwUQWX`）在 GitHub 开发者后台的 **Account permissions** 中已勾选 **`Starring: Read-only`**（经典 OAuth App 使用 `read:user` 即可读取公开 Star）。

---

## 2. 如何绑定校验的指定 PR / Issue / Star 仓库

支持 **3 种方式** 绑定目标仓库（统一归一化为小写 `owner/repo`），静态配置与动态表在开启 `include_dynamic_repos = true` 时会自动合并去重生效。

### 方式一：QQ 群内指令实时管理（推荐，热生效无需重启）

管理员或超级管理员在群聊 / 私聊中直接发送：

```text
# 查看当前生效的全部校验仓库（含静态配置 + 动态表）
/gh verify-repo list

# 添加指定校验仓库（支持 Star / PR / Issue 任意命中）
/gh verify-repo add example-org/example-app
/gh verify-repo add example-org/petit-qqbot

# 移除动态添加的校验仓库
/gh verify-repo remove example-org/example-app
```

> 别名：`/gh verify-repos`、`/gh vrepo`（如 `/gh vrepo add example-org/example-app`）；如果未加载 `github` 插件，宿主内置指令同样支持上述子命令。普通成员仅可查看 `list`，无法增删。

### 方式二：通过 `bot.toml` 静态配置（长期固定仓库推荐）

编辑宿主机上的 `/opt/hx-qqbot/config/bot.toml`，在 `[github_verify]` 段填写 `target_repos`：

```toml
[github_verify]
enabled = true
client_id = "Iv23liOOFGbDr1iwUQWX"
api_base_url = "https://api.github.com"
oauth_base_url = "https://github.com"
oauth_scopes = ["read:user"]

# 路径 A 阈值（如果只想严格按指定仓库放行，可将下方阈值调高，例如 recent_activity_min = 9999）
public_repos_min = 1
recent_days = 14
recent_activity_min = 2

# 路径 B 静态绑定仓库列表（任一仓库有 Star / PR / Issue 即通过）
target_repos = [
  "example-org/example-app",
  "example-org/petit-qqbot",
]
include_dynamic_repos = true
max_checked_repos = 20

# 免确认码模式：网页授权通过即直接落库生效，无需再发 /gh verify-confirm
require_confirm_code = false
bot_display_name = "ExampleBot"
```

修改后重启对应容器生效：

```bash
sudo docker restart hx-qqbot
```

> **提示**：如果你希望**只允许给指定仓库点 Star 或提过 PR/Issue 的人通过**（不走通用活跃开发者路径 A），可把 `public_repos_min` 或 `recent_activity_min` 调大（如 `recent_activity_min = 9999`），这样就会只以路径 B 的指定仓库作为通过条件。

### 方式三：仓库订阅自动联动 & 本机 Admin HTTP API

1. **订阅自动联动**：当 `include_dynamic_repos = true` 时，使用 `/gh watch <owner/repo>` 订阅仓库动态会自动把该仓库以 `source = "subscription"` 写入动态校验白名单（取消订阅时不会误删手动添加的 `manual` 仓库）。
2. **受保护 Admin HTTP API**（需携带 `Authorization: Bearer <ADMIN_TOKEN>`，默认仅监听 `127.0.0.1:8080`）：
   - 查询列表：`GET http://127.0.0.1:8080/admin/github/verify-repos`
   - 添加仓库：
     ```bash
     curl -X POST http://127.0.0.1:8080/admin/github/verify-repos \
       -H "Authorization: Bearer <ADMIN_TOKEN>" \
       -H "Content-Type: application/json" \
       -d '{"repo":"example-org/example-app","source":"manual","added_by":"ops"}'
     ```
   - 删除仓库：
     ```bash
     curl -X DELETE "http://127.0.0.1:8080/admin/github/verify-repos?repo=example-org/example-app" \
       -H "Authorization: Bearer <ADMIN_TOKEN>"
     ```
   - 查看最近校验记录：`GET http://127.0.0.1:8080/admin/github/verifications?limit=50`

---

## 3. 新成员入群自动禁言验证与超时移出（`join_gate`）

### 3.1 自动流转流程

1. **新成员入群（`GROUP_MEMBER_ADD`）**：
   - 若对方是本机器人管理员 / 超级管理员：直接跳过，永不自动禁言。
   - 若 `skip_if_already_verified = true` 且对方此前已通过本机器人 GitHub 校验：免禁言直接发送欢迎放行消息。
   - 其余新成员：立即禁言约 30 天（默认 `2591400` 秒 = 29 天 23 小时 50 分钟，规避与腾讯 30 天上限的时钟偏差报错），并在群内 `@新成员` 发送 **1 小时有效的专属直连验证链接**（无需输入任何确认码）。
2. **验证通过回调**：
   - 新成员点开链接完成 GitHub 只读授权且满足路径 A 或路径 B 后，后端自动落库、调用 `POST /v2/groups/{group_openid}/restrict_chat_setting`（`op=del`）解除禁言，并在群内 `@成员` 发送带 GitHub `@login` 的欢迎语；网页同时提示“验证通过 · 已自动解除禁言”。
3. **1 小时超时巡检（每 30 秒扫描一次）**：
   - 到期未验证时，先实查 `GET /v2/groups/{group_openid}/restrict_chat_setting`：
     - **仍在禁言中** → 调用 `POST /v2/groups/{group_openid}/batch_remove_members` 移出群聊。
     - **已不在禁言名单**（例如群管已手动为其解除禁言）→ 自动标记 `exempted_unmuted`，**绝不踢人**。
     - **中途已主动退群（`GROUP_MEMBER_QUIT`）** → 自动取消挂起任务。
     - **腾讯接口临时报错** → 仅退避重试（最多 5 次），**绝不盲踢**。

### 3.2 首次启用前置条件（QQ 开放平台 + 群内操作）

1. **QQ 开放平台控制台（BotHelper `102000001`）**：
   - 订阅 Webhook 事件：`GROUP_MEMBER_ADD`（群成员入群）、`GROUP_MEMBER_QUIT`（群成员退群）。
   - 开通群管理接口权限：查询/设置群禁言（`restrict_chat_setting`）与移出群成员（`batch_remove_members`）。
   - 如需纯文本消息中直接显示可点击网址，确保 `verify.example.com` 在开放平台 URL 白名单内（若未放白，机器人会自动降级为可点击按钮卡片）。
2. **在目标开发群（如 `100000001`）内**：
   - 将机器人设为 **群管理员**。
   - 管理员发送以下指令一键开启并实时自检权限：

```text
/入群验证 开启    # 为当前群开启入群守卫并自动探测群管禁言接口权限
/入群验证 自检    # 实时调用 QQ 群禁言查询接口验证机器人管理员权限
/入群验证 状态    # 查看当前群守卫状态、待验证人数与本群 group_openid
/入群验证 关闭    # 临时关闭当前群入群守卫
```

> 别名：`/join-gate`、`/进群验证`。

### 3.3 `bot.toml` 完整配置参数参考

```toml
[github_verify.join_gate]
# 总开关
enabled = true
# false 表示仅对 group_openids 或群内执行过 /入群验证 开启 的群生效（推荐，避免误伤其他群）
apply_to_all_groups = false
# 可选：静态固定开启的群 group_openid 列表（可通过 /入群验证 状态 获取）
group_openids = []
# 入群提示与欢迎语中显示的群名称
group_display_name = "星布喵开发群"
# 附在验证提示末尾的普通用户分流引导
fallback_group_hint = "日常使用交流请移步用户交流群 100000002。"
# 入群自动禁言时长（秒，允许范围 60..=2591400，默认 29天23小时50分钟）
mute_duration_secs = 2591400
# 超时未验证且仍处于禁言状态时自动移出的时长（秒，允许范围 60..=86400，默认 3600 = 1小时）
verify_timeout_secs = 3600
# 已验证过的成员重新进群时是否免禁言放行
skip_if_already_verified = true
# 可选：自定义验证通过后的欢迎语模板（支持 {mention}、{github_login}、{group_name}）
# welcome_template = "{mention} 欢迎开发者 @{github_login} 加入 {group_name}，已自动解除禁言！"
```

---

## 4. 常用自查与排障

| 现象 | 排查方式与处理 |
| :--- | :--- |
| `/入群验证 自检` 报权限错误（如 `11282` / `11253` / `40103011` / `40103012`） | 确认机器人已是该群**管理员**，且 QQ 开放平台和群主侧均未关闭机器人禁言/踢人权限。 |
| 新成员入群没有触发禁言或消息 | 检查 QQ 开放平台是否勾选 `GROUP_MEMBER_ADD` 事件，并在群内发 `/入群验证 状态` 确认状态为「已开启」。 |
| 用户点了目标仓库 Star 却提示路径 B 未命中 | 检查 `/gh verify-repo list` 中是否包含该仓库，并确认只读 GitHub App 已开启 `Starring: Read-only` 权限。 |
| 查询指定用户的最新验证明细 | 本人发 `/gh check`；管理员发 `/gh check <member_openid>`。 |
