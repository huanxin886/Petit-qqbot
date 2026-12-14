//! 中性通透磨砂玻璃风（Apple macOS / ChatGPT 质感）OAuth HTML 页面与 QQ 卡片预览画廊。
//!
//! 设计与安全不变量：
//! - 零外链 CDN，CSS / JS 编译期 `include_str!` 内联，配合 [`security_headers`] 下发严格 CSP。
//! - 零顶部/左侧彩色横条、零点阵网格、零紫/青霓虹光晕、零全大写装饰眉标，全部使用自然克制中文文案。
//! - `success` / `short-code` / `error` 内置类 ChatGPT 两阶段校验动画（尊重 `prefers-reduced-motion`
//!   与 `?instant=1` 直达终态，`?demo=1` 显示轻量「重新校验」重播按钮）。
//! - 所有动态文本强制经 [`escape_html`] 转义；所有链接/头像 URL 强制经 [`sanitize_url`] 拦截危险协议。

mod gallery;
mod verify;

pub use gallery::{render_card_gallery_page, sample_gallery_cards};
pub use verify::{
    VerifyGuidePageData, VerifyResultPageData, render_verify_disabled_page,
    render_verify_guide_page, render_verify_result_page,
};

use std::fmt::Write as _;

use qq_official_types::CardSpec;

const TOKENS_CSS: &str = include_str!("../templates/tokens.css");
const BASE_CSS: &str = include_str!("../templates/base.css");
const EXTRAS_CSS: &str = include_str!("../templates/extras.css");
const GALLERY_CSS: &str = include_str!("../templates/gallery.css");
const APP_JS: &str = include_str!("../templates/app.js");

/// OAuth 与卡片预览页统一安全响应头（禁止 iframe 嵌入、MIME 嗅探、Referer 泄露与缓存）。
#[must_use]
pub fn security_headers() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data: https://avatars.githubusercontent.com; font-src 'self' data:; form-action 'self' https://github.com; frame-ancestors 'none'; base-uri 'none'",
        ),
        ("X-Frame-Options", "DENY"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
    ]
}

/// 绑定成功页（私聊直绑）渲染数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindSuccessPageData {
    pub github_login: String,
    pub github_id: u64,
    pub avatar_url: Option<String>,
    pub bot_id: String,
    pub masked_openid: String,
    pub scopes: Vec<String>,
    /// 安全关闭倒计时秒数（`0` 表示不自动倒计时）。
    pub auto_close_secs: u64,
}

/// 群聊防抢绑 6 位一次性短码页渲染数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortCodePageData {
    pub github_login: String,
    pub avatar_url: Option<String>,
    pub bot_id: String,
    pub short_code: String,
    /// QQ 内执行的确认指令前缀（默认 `"/github confirm"`）。
    pub command_prefix: String,
    pub ttl_secs: u64,
    pub expires_at_unix: i64,
    pub max_attempts: u32,
}

/// 面向终端用户的人性化错误分类（绝不暴露堆栈或原始 JSON）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorPageKind {
    /// 授权链接已过期（超过 5 分钟 TTL）。
    StateExpired,
    /// 无效或已消费的授权 `state`。
    InvalidState,
    /// 用户在 GitHub 拒绝授权。
    OauthDenied,
    /// 短码连续输错次数超限已作废。
    ShortCodeLocked,
    /// GitHub 上游或宿主服务暂时不可用。
    ServiceUnavailable,
}

/// 错误页渲染数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorPageData {
    pub kind: ErrorPageKind,
    /// 可选覆盖标题（为空时使用内置自然中文文案）。
    pub title_override: Option<String>,
    /// 可选简短中文补充说明（调用方严禁传入堆栈、token 或原始错误 JSON）。
    pub detail_override: Option<String>,
    pub request_id: String,
}

/// 授权前确认引导页渲染数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindGuidePageData {
    pub bot_name: String,
    pub bot_id: String,
    pub masked_openid: String,
    pub is_group: bool,
    pub scopes: Vec<String>,
    pub authorize_url: String,
    pub expires_in_secs: u64,
}

/// 卡片画廊单条展示项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GalleryCardItem {
    pub label: String,
    pub scenario: String,
    pub bot_name: String,
    pub timestamp_label: String,
    pub spec: CardSpec,
}

/// 1. 渲染私聊直绑成功页（两阶段校验态 → SVG 勾选描边 + 单次涟漪 → 极简账号行 → 胶囊按钮）。
#[must_use]
pub fn render_bind_success_page(data: &BindSuccessPageData) -> String {
    let login = escape_html(&data.github_login);
    let masked_qq = escape_html(&data.masked_openid);
    let gh_avatar = render_avatar(data.avatar_url.as_deref(), &data.github_login);

    let scope_text = if data.scopes.is_empty() {
        "read:user".to_owned()
    } else {
        data.scopes
            .iter()
            .map(|s| escape_html(s))
            .collect::<Vec<_>>()
            .join(" · ")
    };

    let close_note = if data.auto_close_secs > 0 {
        format!(
            r#"<span id="auto-close-text" data-close-secs="{}">{} 秒后可自动关闭</span>"#,
            data.auto_close_secs, data.auto_close_secs
        )
    } else {
        r#"<span id="auto-close-text">可直接关闭此页面返回 QQ</span>"#.to_owned()
    };

    let verify_html = render_verify_pane("正在校验授权…");
    let body = format!(
        r#"<main class="stage">
  <section class="glass-card is-verifying" data-verify="true" data-step-1="正在校验授权…" data-step-2="确认账号关联…" aria-labelledby="page-title">
    <div class="glass-sheen" aria-hidden="true"></div>
    {verify_html}
    <div class="result-pane">
      <div class="status-circle tone-success" aria-hidden="true">
        <span class="ripple-once"></span>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path class="draw-check" d="M5.5 12.8l4.2 4.2L18.5 8"></path>
        </svg>
      </div>
      <h1 id="page-title" class="title">绑定完成</h1>
      <p class="subtitle">凭据已加密保存于宿主，插件无法读取明文令牌。</p>

      <div class="identity-row" role="group" aria-label="已关联账号">
        <div class="id-side">
          {gh_avatar}
          <div style="min-width:0">
            <div class="id-name">@{login}</div>
            <div class="id-sub">GitHub</div>
          </div>
        </div>
        <span class="id-swap" aria-hidden="true">↔</span>
        <div class="id-side right">
          <div style="min-width:0">
            <div class="id-name mono nowrap">{masked_qq}</div>
            <div class="id-sub">QQ</div>
          </div>
          <span class="avatar" aria-hidden="true">QQ</span>
        </div>
      </div>

      <div class="scope-line">
        <span class="nowrap">已授权范围</span>
        <span class="scope-tags">{scope_text}</span>
      </div>

      <button id="close-page-btn" type="button" class="btn btn-primary">完成</button>

      <div class="card-foot">
        {close_note}
        <span class="mono nowrap">UID {github_id}</span>
      </div>
    </div>
  </section>
  <button id="replay-verify-btn" type="button" class="replay-link">重新校验</button>
</main>"#,
        github_id = data.github_id,
    );

    render_shell("绑定完成 · Hx-qqbot", false, &body)
}

/// 2. 渲染群聊防抢绑 6 位一次性短码页（两阶段校验 → 6 格逐格弹性浮现 → 一键复制 → 极细 2px 倒计时条）。
#[must_use]
pub fn render_short_code_page(data: &ShortCodePageData) -> String {
    let login = escape_html(&data.github_login);
    let prefix = data.command_prefix.trim();
    let effective_prefix = if prefix.is_empty() {
        "/github confirm"
    } else {
        prefix
    };
    let clean_code: String = data.short_code.chars().take(6).collect();
    let full_cmd = format!("{effective_prefix} {clean_code}");
    let full_cmd_escaped = escape_html(&full_cmd);

    let mut digits_html = String::new();
    let chars: Vec<char> = clean_code.chars().collect();
    for i in 0..6 {
        let ch = chars.get(i).copied().unwrap_or('-');
        let _ = write!(
            digits_html,
            r#"<div class="code-digit" aria-label="第 {} 位">{}</div>"#,
            i + 1,
            escape_html(&ch.to_string())
        );
    }

    let init_mm = data.ttl_secs / 60;
    let init_ss = data.ttl_secs % 60;
    let verify_html = render_verify_pane("正在校验授权…");

    let body = format!(
        r#"<main class="stage">
  <section class="glass-card is-verifying" data-verify="true" data-step-1="正在校验授权…" data-step-2="生成一次性确认码…" aria-labelledby="page-title">
    <div class="glass-sheen" aria-hidden="true"></div>
    {verify_html}
    <div class="result-pane">
      <div class="status-circle tone-neutral" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
          <rect x="4.5" y="11" width="15" height="9" rx="2.5"></rect>
          <path d="M8.5 11V7.5a3.5 3.5 0 0 1 7 0V11"></path>
        </svg>
      </div>
      <h1 id="page-title" class="title">输入确认码</h1>
      <p class="subtitle">已验证 @{login}。请在 QQ 中发送下方指令，避免群聊链接被他人误绑。</p>

      <div id="short-code-panel" class="code-panel" data-ttl="{ttl_secs}" data-exp="{exp_unix}" title="点击复制确认指令">
        <div class="code-grid" role="group" aria-label="6 位一次性确认码">{digits_html}</div>
        <div class="ttl-meta">
          <span>有效时间</span>
          <span id="ttl-text" class="mono nowrap">{init_mm:02}:{init_ss:02}</span>
        </div>
        <div class="ttl-bar" aria-hidden="true">
          <div id="ttl-bar-fill" class="ttl-bar-fill"></div>
        </div>
      </div>

      <div class="cmd-preview" aria-label="确认指令">{full_cmd_escaped}</div>

      <button
        id="copy-code-btn"
        type="button"
        class="btn btn-primary"
        data-copy="{full_cmd_escaped}"
        data-label="复制确认指令"
        data-copied-label="已复制，前往 QQ 发送"
      >
        <span class="btn-icon" aria-hidden="true">
          <svg class="ic-copy" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="9" y="9" width="12" height="12" rx="2.5"></rect>
            <path d="M5 15H4a2 2 0 0 1-2-2V4.5A2.5 2.5 0 0 1 4.5 2H13a2 2 0 0 1 2 2v1"></path>
          </svg>
          <svg class="ic-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
            <path d="M5 13l4.5 4.5L19 7.5"></path>
          </svg>
        </span>
        <span data-btn-text>复制确认指令</span>
      </button>

      <p id="expired-notice" class="hint-note danger hidden" role="alert">确认码已过期，请回 QQ 发送 /github bind 重新获取。</p>
      <p class="hint-note">仅限本人发送，请勿转发他人 · 最多可尝试 {max_attempts} 次</p>
    </div>
  </section>
  <button id="replay-verify-btn" type="button" class="replay-link">重新校验</button>
</main>"#,
        ttl_secs = data.ttl_secs,
        exp_unix = data.expires_at_unix,
        max_attempts = data.max_attempts,
    );

    render_shell("输入确认码 · Hx-qqbot", false, &body)
}

/// 3. 渲染人性化中文错误页（两阶段校验 → `×` 描边 + 280ms 轻量水平微震 → 淡灰可复制参考码 → 单色胶囊按钮）。
#[must_use]
pub fn render_error_page(data: &ErrorPageData) -> String {
    let (tone_cls, default_title, default_detail, btn_label): (&str, &str, &str, &str) =
        match data.kind {
            ErrorPageKind::StateExpired => (
                "tone-warning",
                "链接已失效",
                "授权链接仅在 5 分钟内有效，请回到 QQ 发送 /github bind 重新获取。",
                "返回重试",
            ),
            ErrorPageKind::InvalidState => (
                "tone-danger",
                "请求无法校验",
                "该链接已使用或签名状态失效，请勿重复刷新页面。",
                "重新授权",
            ),
            ErrorPageKind::OauthDenied => (
                "tone-neutral",
                "已取消授权",
                "未获取或保存你的任何 GitHub 账号信息，随时可重新发起绑定。",
                "关闭页面",
            ),
            ErrorPageKind::ShortCodeLocked => (
                "tone-danger",
                "验证次数过多",
                "确认码已自动作废，请回 QQ 重新发起绑定获取新码。",
                "返回重试",
            ),
            ErrorPageKind::ServiceUnavailable => (
                "tone-danger",
                "暂时无法完成",
                "连接 GitHub 时出现网络波动，请稍后再试。",
                "返回重试",
            ),
        };

    let title = escape_html(data.title_override.as_deref().unwrap_or(default_title));
    let detail = escape_html(data.detail_override.as_deref().unwrap_or(default_detail));
    let req_id = escape_html(&data.request_id);
    let verify_html = render_verify_pane("正在校验授权…");

    let body = format!(
        r#"<main class="stage">
  <section class="glass-card is-verifying" data-verify="true" data-step-1="正在校验授权…" data-step-2="验证签名状态…" aria-labelledby="page-title">
    <div class="glass-sheen" aria-hidden="true"></div>
    {verify_html}
    <div class="result-pane">
      <div class="status-circle {tone_cls} shake-micro" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <path class="draw-x-1" d="M7.5 7.5l9 9"></path>
          <path class="draw-x-2" d="M16.5 7.5l-9 9"></path>
        </svg>
      </div>
      <h1 id="page-title" class="title">{title}</h1>
      <p class="subtitle">{detail}</p>

      <button
        type="button"
        class="ref-chip"
        data-copy="{req_id}"
        data-label="参考码 {req_id}"
        data-copied-label="已复制参考码"
        title="点击复制参考码"
      >
        <span data-btn-text>参考码 {req_id}</span>
      </button>

      <button id="close-page-btn" type="button" class="btn btn-primary">{btn_label}</button>
      <p id="auto-close-text" class="hint-note">你的账号未做任何更改</p>
    </div>
  </section>
  <button id="replay-verify-btn" type="button" class="replay-link">重新校验</button>
</main>"#
    );

    render_shell("授权未完成 · Hx-qqbot", false, &body)
}

/// 4. 渲染授权前确认引导页（GitHub 图标 + 脉冲连接点 + QQ 图标 + 无框感权限勾选列表 + 胶囊 CTA）。
#[must_use]
pub fn render_bind_guide_page(data: &BindGuidePageData) -> String {
    let bot_name = escape_html(&data.bot_name);
    let masked_qq = escape_html(&data.masked_openid);
    let safe_url = sanitize_url(&data.authorize_url).unwrap_or("#");
    let href = escape_html(safe_url);

    let mode_hint = if data.is_group {
        "授权后将生成 6 位确认码，在 QQ 内回填生效"
    } else {
        "授权后将直接关联当前私聊 QQ 账号"
    };

    let scopes: Vec<&str> = if data.scopes.is_empty() {
        vec!["read:user"]
    } else {
        data.scopes.iter().map(String::as_str).collect()
    };
    let mut perm_rows = String::new();
    for scope in scopes {
        let _ = write!(
            perm_rows,
            r#"<li class="perm-item">
          <svg class="perm-check" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3.5 8.5l2.8 2.8 6.2-6.3"></path></svg>
          <span class="perm-text">{}</span>
          <span class="perm-scope">{}</span>
        </li>"#,
            escape_html(describe_github_scope(scope)),
            escape_html(scope),
        );
    }

    let body = format!(
        r#"<main class="stage">
  <section class="glass-card" aria-labelledby="page-title">
    <div class="glass-sheen" aria-hidden="true"></div>
    <div class="result-pane">
      <div class="connect-pair" aria-hidden="true">
        <span class="app-orb">
          <svg viewBox="0 0 24 24" fill="currentColor">
            <path fill-rule="evenodd" clip-rule="evenodd" d="M12 2C6.475 2 2 6.475 2 12c0 4.425 2.862 8.162 6.838 9.488.5.087.687-.213.687-.475 0-.238-.012-1.025-.012-1.863-2.513.463-3.163-.612-3.363-1.175-.112-.287-.6-1.175-1.025-1.412-.35-.188-.85-.65-.012-.663.787-.012 1.35.725 1.537 1.025.9 1.513 2.338 1.088 2.913.825.087-.65.35-1.087.637-1.337-2.225-.25-4.55-1.113-4.55-4.938 0-1.087.388-1.987 1.025-2.687-.1-.25-.45-1.275.1-2.65 0 0 .838-.263 2.75 1.025A9.28 9.28 0 0 1 12 6.8c.85 0 1.7.112 2.5.337 1.912-1.3 2.75-1.025 2.75-1.025.55 1.375.2 2.4.1 2.65.637.7 1.025 1.588 1.025 2.688 0 3.837-2.338 4.687-4.563 4.937.363.313.675.913.675 1.85 0 1.338-.012 2.413-.012 2.75 0 .262.187.575.687.475A10.013 10.013 0 0 0 22 12c0-5.525-4.475-10-10-10z"></path>
          </svg>
        </span>
        <span class="pulse-dots"><span></span><span></span><span></span></span>
        <span class="app-orb">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
            <path d="M20 11.5a7.5 7.5 0 0 1-11.2 6.5L4 19.2l1.2-4.4A7.5 7.5 0 1 1 20 11.5z"></path>
            <circle cx="9.6" cy="11.5" r="0.8" fill="currentColor"></circle>
            <circle cx="14.4" cy="11.5" r="0.8" fill="currentColor"></circle>
          </svg>
        </span>
      </div>

      <h1 id="page-title" class="title">连接 {bot_name}</h1>
      <p class="subtitle">为 {masked_qq} 关联 GitHub 账号，以便在 QQ 中以你的身份评论或审批。</p>

      <ul class="perm-list" aria-label="请求的权限">{perm_rows}</ul>

      <a id="github-auth-cta" href="{href}" class="btn btn-primary" rel="noopener noreferrer">
        <svg class="btn-spinner" viewBox="0 0 24 24" aria-hidden="true">
          <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-opacity="0.25" stroke-width="2"></circle>
          <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-dasharray="32 60"></circle>
        </svg>
        <span data-btn-text>使用 GitHub 继续</span>
        <svg class="btn-arrow" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M5 12h14"></path>
          <path d="M13 6l6 6-6 6"></path>
        </svg>
      </a>

      <p class="hint-note">{mode_hint}</p>
      <div class="card-foot">
        <span>令牌仅加密保存于宿主</span>
        <span class="nowrap">高危操作二次确认</span>
      </div>
    </div>
  </section>
</main>"#
    );

    render_shell("连接 GitHub · Hx-qqbot", false, &body)
}

/// 严格转义 HTML 文本与属性值中的所有危险字符（防反射型/存储型 XSS）。
#[must_use]
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '`' => out.push_str("&#x60;"),
            other => out.push(other),
        }
    }
    out
}

/// 仅放行 `https://`、`http://` 或单斜杠站内相对路径，拦截 `javascript:` / `data:` / `//evil.com`。
#[must_use]
pub fn sanitize_url(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://")
        || lower.starts_with("http://")
        || (trimmed.starts_with('/') && !trimmed.starts_with("//"))
    {
        Some(trimmed)
    } else {
        None
    }
}

/// 脱敏展示 QQ OpenID（保留前 4 位与后 4 位，避免完整标识符暴露在截图中）。
#[must_use]
pub fn mask_openid(openid: &str) -> String {
    let chars: Vec<char> = openid.trim().chars().collect();
    if chars.len() <= 8 {
        if chars.len() <= 2 {
            return "****".to_owned();
        }
        let head: String = chars[..2].iter().collect();
        return format!("{head}****");
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

fn render_verify_pane(initial_text: &str) -> String {
    let text = escape_html(initial_text);
    format!(
        r#"<div class="verify-pane" role="status" aria-live="polite">
      <div class="spinner-wrap" aria-hidden="true">
        <span class="spinner-ring-pulse"></span>
        <span class="spinner-badge">
          <svg class="spinner-svg" viewBox="0 0 24 24">
            <circle class="spinner-track" cx="12" cy="12" r="9.5"></circle>
            <circle class="spinner-arc" cx="12" cy="12" r="9.5"></circle>
          </svg>
        </span>
      </div>
      <div id="verify-caption" class="verify-caption">{text}</div>
    </div>"#
    )
}

pub(super) fn render_shell(title: &str, include_gallery_css: bool, content_html: &str) -> String {
    let extra_css = if include_gallery_css { GALLERY_CSS } else { "" };
    render_shell_with_css(title, extra_css, content_html)
}

pub(super) fn render_shell_with_css(title: &str, extra_css: &str, content_html: &str) -> String {
    let title_esc = escape_html(title);

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>{title_esc}</title>
<style>{TOKENS_CSS}{BASE_CSS}{EXTRAS_CSS}{extra_css}</style>
<noscript><style>.verify-pane{{display:none!important}}.result-pane{{display:flex!important}}</style></noscript>
<script>{APP_JS}</script>
</head>
<body>
<div class="ambient" aria-hidden="true">
  <div class="orb orb-a"></div>
  <div class="orb orb-b"></div>
  <div class="orb orb-c"></div>
  <div class="noise"></div>
</div>
<header class="topbar">
  <div class="brand">
    <span class="brand-mark">HX</span>
    <span>Hx-qqbot</span>
  </div>
  <button id="theme-toggle" type="button" class="theme-toggle" aria-label="切换明暗主题" title="切换主题">
    <svg class="icon-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <circle cx="12" cy="12" r="4"></circle>
      <path d="M12 2.5v2M12 19.5v2M5.28 5.28l1.42 1.42M17.3 17.3l1.42 1.42M2.5 12h2M19.5 12h2M5.28 18.72l1.42-1.42M17.3 6.7l1.42-1.42"></path>
    </svg>
    <svg class="icon-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <path d="M20.5 13.2A8.5 8.5 0 1 1 10.8 3.5a6.7 6.7 0 0 0 9.7 9.7z"></path>
    </svg>
  </button>
</header>
{content_html}
<footer class="page-footer">Hx-qqbot</footer>
</body>
</html>"#
    )
}

pub(super) fn render_avatar(avatar_url: Option<&str>, login: &str) -> String {
    let initial: String = login
        .trim()
        .chars()
        .next()
        .map(|c| c.to_ascii_uppercase().to_string())
        .unwrap_or_else(|| "G".to_owned());
    let init_esc = escape_html(&initial);
    if let Some(url) = avatar_url.and_then(sanitize_url) {
        if url.starts_with("https://avatars.githubusercontent.com/") {
            return format!(
                r#"<span class="avatar"><img src="{}" alt="{init_esc}" referrerpolicy="no-referrer"></span>"#,
                escape_html(url)
            );
        }
    }
    format!(r#"<span class="avatar" aria-hidden="true">{init_esc}</span>"#)
}

fn describe_github_scope(scope: &str) -> &'static str {
    match scope {
        "read:user" => "读取公开用户名与头像",
        "user:email" => "读取账号邮箱（只读）",
        "public_repo" => "操作公开仓库的 Issue 与 PR",
        "repo" => "读写有权限仓库的 PR、评论与标签",
        "read:org" => "查看所属组织的公开信息",
        _ => "按配置请求的扩展权限",
    }
}
