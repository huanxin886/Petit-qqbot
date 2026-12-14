# hx-qqbot-verify-web

ExampleBot QQ 机器人的极简 GitHub 只读身份与活跃度验证前端，独立托管于 **Cloudflare Workers Static Assets**（`https://verify.example.com`），与后端服务（`https://bot.example.com`）前后端分离。

- **零第三方依赖**：纯原生 ESM Worker + 静态 HTML/CSS/JS，全站严格 CSP（无 `unsafe-inline` / `unsafe-eval` / 外部 CDN）
- **防伪造设计**：彻底移除离线 `?demo=` 预览入口与画廊，所有验证结果均来自后端 60 秒一次性不透明票据（`#t=<ticket>`），页面加载瞬间立即通过 `history.replaceState` 擦除 URL hash

## 目录结构

```text
.
├─ .github/
│  └─ workflows/
│     └─ deploy.yml          # PR 仅校验；push main / 手动触发自动部署 + /healthz 冒烟
├─ .gitignore
├─ package.json              # 提供 npm run check 与 npm test（零依赖）
├─ wrangler.jsonc            # Cloudflare Workers Static Assets 与自定义域名绑定
├─ scripts/
│  └─ check.mjs              # 语法、UTF-8 无 BOM/LF、<=600 行、CSP 与危险 sink 校验
├─ src/
│  └─ worker.mjs             # 静态路由、全响应安全头、敏感路径屏蔽与最小化 API 代理
├─ public/
│  ├─ index.html             # 极简纯验证单卡首页（/ 与 /verify-guide*）
│  ├─ guide.html             # 静默兼容手机端 /gh bind 的授权引导页（需合法 ?state=）
│  ├─ result.html            # 统一一次性回执结果页（/result，Cache-Control: no-store）
│  ├─ 404.html               # 404 降级页
│  ├─ favicon.svg            # 站点图标
│  └─ assets/
│     ├─ tokens.css          # 中性透明磨砂玻璃色板与主题 token
│     ├─ base.css            # 玻璃主卡、2/3 步校验动画与 6 格短码样式
│     ├─ extras.css          # 按钮、状态胶囊、参考码、语义圆点与减弱动效规则
│     ├─ verify.css          # 3 步校验清单、双轨 OR 规则与结果明细样式
│     ├─ theme.js            # 零闪烁主题初始化与纯 DOM 安全工具
│     ├─ guide.js            # /（及 /verify-guide）与 /guide 共享脚本
│     ├─ result-views.js     # 6 种一次性回执态的纯 DOM 视图渲染器
│     └─ result.js           # hash 立即擦除、票据兑换与 2/3 步结果动画
└─ tests/
   └─ worker.test.mjs        # Node 原生单元测试（node:test）
```

## 路由与安全边界

- **页面路由**：
  - `/`、`/index.html`、`/verify-guide`、`/verify-guide/`、`/verify-guide.html` → `/index.html`（`200`，`no-cache, must-revalidate`）
  - `/guide`、`/guide/`、`/guide.html` → `/guide.html`（静默兼容 `/gh bind`，不设公开导航入口）
  - `/result`、`/result/`、`/result.html` → `/result.html`（`no-store`）
  - `/assets/*`、`/favicon.svg` → 静态资源（`public, max-age=300, must-revalidate`）
  - 其他路径（含已移除的 `/gallery`）→ `/404.html`（`404`，`no-store`）
- **兼容重定向（302，`no-store`）**：
  - `/oauth/github-verify/guide` → `/`
  - `/oauth/github/guide` → `/guide`
  - 仅保留通过校验的 `state`、`mode`、`theme`、`instant` 参数，自动剔除其他参数。
- **最小化 API 代理**：
  - `GET /healthz`：边缘层探活（`{"status":"ok","service":"hx-qqbot-web"}`）。
  - `GET /api/oauth/meta` → `${API_ORIGIN}/api/oauth/meta`（`no-cache`，剥离 `Cookie`/`Authorization`）。
  - `POST /api/oauth/ticket` → `${API_ORIGIN}/api/oauth/result`（仅接受 `application/json`、流式严格 `<= 4096` 字节、正则校验并仅转发 `{ ticket }`，强制 `no-store`）。
- **默认屏蔽（404 JSON，`no-store`）**：`/admin*`、`/openapi.json`、`/docs*`、`/webhook*`（含 `%` 编码、大小写与多斜杠变体）。

## 本地校验与调试

需要 Node.js 20+（推荐 Node 24，与 CI 一致），无需 `npm install`：

```bash
# 运行静态安全、CSP、编码、行数与语法检查
npm run check

# 运行 Worker 单元测试
npm test
```

本地启动 Wrangler 预览：

```bash
npx wrangler@4 dev
# 连接本地后端调试
npx wrangler@4 dev --var API_ORIGIN:http://127.0.0.1:8080
```

## GitHub Actions 自动部署

仓库内置 `.github/workflows/deploy.yml`：
- **Pull Request**：仅执行 `verify`（`npm run check && npm test`），不读取 Secrets，也不执行部署。
- **Push 到 `main` / 手动 `workflow_dispatch`**：先执行 `verify`，通过后使用 `cloudflare/wrangler-action@v3`（Wrangler v4）部署 `hx-qqbot-web` 并绑定 `verify.example.com` 自定义域名，随后对 `https://verify.example.com/healthz` 执行冒烟校验。

在 GitHub 仓库 **Settings → Secrets and variables → Actions** 中配置以下 2 个 Secrets：

| Secret 名称 | 说明 | 建议最小权限 |
| --- | --- | --- |
| `CLOUDFLARE_ACCOUNT_ID` | Cloudflare 账户 ID | 对应账户只读标识符 |
| `CLOUDFLARE_API_TOKEN` | Cloudflare API Token | **Account**: `Workers Scripts: Edit`；**Zone**（仅限 `example.com`）: `Workers Routes: Edit`、`DNS: Edit`（用于维护 `custom_domain`） |
