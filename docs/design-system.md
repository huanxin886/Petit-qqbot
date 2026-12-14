# Hx-qqbot Design System（克制精密风）

> 灵感与基准：**Linear / GitHub / Vercel / Stripe**。
> 权威代码实现：`crates/qq-official-types/src/card.rs`（`CardTone`、`CardSpec`、`CardBuilder`、`RenderMode`）。

## 1. 核心美学原则

1. **信息层级优先于装饰**：禁用花哨 emoji 堆砌、彩虹分割线与全大写惊叹号；仅用单色几何语义微标（`◆` / `●` / `✓` / `△` / `✕` / `◈`）表达状态。
2. **高信噪比与留白**：单卡聚焦一件事；元数据字段（`fields`）建议 **≤ 8 项**，关键标识（分支名、commit SHA、短 ID `#r12`）使用等宽行内代码高亮。
3. **单一视觉焦点**：单卡主操作按钮（`Primary`，蓝底白字）建议 **≤ 1 个**；危险操作（`Danger`）仅用于不可逆动作（合并/关闭/解绑/禁言）。
4. **优雅降级**：任何卡片均通过结构化 `CardSpec` 描述，在无原生 Markdown 权限的 Bot 上也能自动降级为清晰对齐的纯文本卡片。

## 2. 语义色板（亮 / 暗双主题 Hex）

常量直接由 `CardTone::palette()` 导出，供 OAuth 绑定页、管理台 HTML 与 PNG 卡片渲染器共享：

| `CardTone` | 微标 | 语义场景 | Light Accent | Light Surface | Dark Accent | Dark Surface |
| --- | :---: | --- | :---: | :---: | :---: | :---: |
| `neutral` | `◆` | 常规信息、帮助、草稿 | `#52525B` | `#F4F4F5` | `#A1A1AA` | `#27272A` |
| `info` | `●` | 进行中、PR Open、状态查询 | `#2563EB` | `#EFF6FF` | `#60A5FA` | `#172554` |
| `success` | `✓` | 通过、在线、绑定成功 | `#16A34A` | `#F0FDF4` | `#4ADE80` | `#052E16` |
| `warning` | `△` | 告警、待二次确认、配额临近 | `#D97706` | `#FFFBEB` | `#FBBF24` | `#451A03` |
| `danger` | `✕` | 失败、拒绝、高危操作确认 | `#DC2626` | `#FEF2F2` | `#F87171` | `#450A0A` |
| `merged` | `◈` | PR Merged、版本发布、归档 | `#7C3AED` | `#F5F3FF` | `#A78BFA` | `#2E1065` |

### 中性基底色（Web / OAuth / PNG 页面）

| Token | Light | Dark | 用途 |
| --- | :---: | :---: | --- |
| `--bg-canvas` | `#FAFAFA` | `#09090B` | 页面画布背景 |
| `--bg-surface` | `#FFFFFF` | `#111113` | 卡片容器表面 |
| `--bg-subtle` | `#F4F4F5` | `#18181B` | 代码块 / 确认码底槽 |
| `--border-hairline` | `#E4E4E7` | `#27272A` | 1px 细边框与分割线 |
| `--text-primary` | `#09090B` | `#FAFAFA` | 主标题与正文 |
| `--text-secondary` | `#52525B` | `#A1A1AA` | Eyebrow、标签与说明 |
| `--text-muted` | `#71717A` | `#71717A` | 时间戳与页脚 |

## 3. QQ Markdown 卡片五段式排版规则

每张 `CardSpec` 按严格顺序组织为 5 个区块；段与段之间插入单独一行零宽空格 `\u{200B}`，避免 QQ iOS / Android / 桌面端折叠连续换行导致画面拥挤。

```markdown
GITHUB · example-org/example-repo · #r12
### ◈ Fix race in TokenRefresher  `MERGED`
​
> Singleflight mutex eliminates duplicate token fetches.
​
**Branch**  `fix/token-singleflight`
**Author**  @example-user
​
已通过 8 路并发过期回环测试，并将 token 响应有效期同时兼容整数与字符串…
​
![ci-summary #640px #320px](https://cdn.example.com/ci.png)
​
***
2026-12-07 17:45 · #r12
```

| 段落 | 字段 | 约束与细节 |
| --- | --- | --- |
| **1. Eyebrow** | `eyebrow` | 极简来源上下文，用中点 ` · ` 分隔（如 `GITHUB · owner/repo · #r12`），自动转义 |
| **2. Header** | `tone` + `title` + `badge` | `### {glyph} {title}  \`{badge}\``；`title` 必填非空；`badge` 简短全大写（如 `OPEN` / `MERGED` / `FAILED` / `ONLINE`） |
| **3. Summary** | `summary_quote` | 1~2 行结论引用条，每行前缀 `> ` |
| **4. Detail** | `fields` / `body_markdown` / `image` | `fields` 推荐 ≤ 8 项；`body_markdown` 默认 `escape_body = true` 防注入，并按 `body_max_chars`（默认 `1200` 标量字符）截断为 `…`；图片使用 `![alt #Wpx #Hpx](url)` 显式锁宽高防布局抖动 |
| **5. Footnote** | `footnote` | `***` 细线分隔，仅放时间、短 ID 或极简操作提示 |

> **转义顺序不变量**：正文渲染时必须**先按 `char` 截断，再执行 `escape_qq_markdown`**，防止截断恰好落在反斜杠转义符中间。

## 4. Inline Keyboard 按钮分级规范

| `ButtonStyle` | 枚举值 | QQ 客户端外观 | 使用规范 |
| --- | :---: | --- | --- |
| `Secondary` | `0` | 灰线框 | 次要操作、刷新、取消、关闭 |
| `Outline` | `1` | 蓝线框 | 辅助强调、外链跳转（`Link`）、详情展开 |
| `Danger` | `3` | 白底红字 | 高危/不可逆操作（合并、关闭 Issue/PR、解绑、禁言） |
| `Primary` | `4` | 蓝底白字 | 唯一核心主操作（如“批准 PR”“确认绑定”） |

### 硬约束（`validate()` 拒绝）vs 软约束（`validate_enterprise()` 告警）

- **硬约束（QQ 官方协议）**：
  - 最多 **5 行**，每行 **1~5 键**（禁止空行）。
  - 每个按钮的 `id` 与 `label` 均不得为空或纯空白。
- **软约束（大厂视觉护栏）**：
  - 单卡 `Primary` 按钮 **≤ 1 个**（`MultiplePrimaryButtons`）。
  - 单行按钮推荐 **1~3 个**（`RowExceedsRecommendedColumns`），避免移动端文案挤压截断。
  - 元数据 `fields` 推荐 **≤ 8 项**（`TooManyFields`）。
  - 按钮 `label` 推荐 **≤ 16 字符**（`LongButtonLabel`）。
  - 建议为关键 `Callback` 按钮补充 `plain_hint`（如 `/gh approve #r12`），以便纯文本降级时保留可操作性。

## 5. 三级自动渲染降级策略（`RenderMode`）

当 `render_mode = "auto"` 时，宿主按以下顺序尝试并记录实际结果到 `QqSendResult.rendered_mode`：

1. **`native_markdown`**：调用 `card.render_native_markdown()` 发送原生 Markdown + Inline Keyboard。
2. **`template_markdown`**：若 QQ 返回 `QqApiError::is_markdown_unsupported()` 且当前 Bot 配置了模板 ID，自动使用 `card.render_template_markdown(template_id, &mapping)` 重试。
3. **`plain_text`**：若仍无权限或未配置模板，降级为 `card.render_plain_text()`：
   - 保留语义微标与 `[BADGE]`、左侧竖线引用条 `│ `
   - 按最长键名（封顶 16 字符）空格对齐 `Key : Value`
   - 底部汇总 `Command` / `Link` / 带 `plain_hint` 的可执行指令提示，用 `  |  ` 分隔

## 6. OAuth 与管理 Web 页面视觉规范

适用于 GitHub OAuth 绑定引导页、一次性确认码展示页及错误页：

- **版式**：单栏居中卡片（`max-width: 440px`，桌面端垂直居中留足呼吸感，移动端 `16px` 外边距），`1px solid var(--border-hairline)`，`border-radius: 12px`，克制微阴影（亮色 `0 1px 2px rgba(0,0,0,.04), 0 8px 24px rgba(0,0,0,.04)`，暗色禁用高光发光阴影）。
- **字体**：系统无衬线栈（`Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif`）；确认码、命令与仓库 ID 使用等宽字体栈（`"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace`）配合 `tabular-nums`。
- **双主题**：原生遵循 `@media (prefers-color-scheme: dark)`，不依赖外链 CDN CSS/JS（保障内网/离线零外部请求与严格 CSP）。
- **一次性确认码**：独立底槽展示 6 位等宽数字/短码，附一键复制指令按钮（如 `/gh confirm 482913`），清晰标注剩余有效期与“仅限本人在 QQ 内发送，切勿转发他人”的 `warning` 提示条。
- **状态反馈**：绑定成功/失败/过期页顶部放置对应 `CardTone` 几何微标与 1 句明确结论 + 下一步操作提示，绝不暴露内部堆栈或 token。
