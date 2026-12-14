//! 只读 GitHub 身份与活跃度校验页（v2 中性通透磨砂玻璃风，三步递进类 ChatGPT 校验动画）。
//!
//! - 复刻 `tokens.css` / `base.css` / `extras.css` / `verify.css`，零外链 CDN、零彩色横条、零点阵、零霓虹。
//! - 支持 `?theme=light|dark`、`?instant=1`、`?demo=1`、`prefers-reduced-motion: reduce` 与 `<noscript>`。
//! - 所有动态文本强制经 [`escape_html`] 转义；所有 URL 强制经 [`sanitize_url`] 校验。

use std::fmt::Write as _;

use bot_rpc_schema::{GithubVerifyRecord, VerifyPassReason};

use super::{escape_html, render_avatar, render_shell_with_css, sanitize_url};

const VERIFY_CSS: &str = include_str!("../templates/verify.css");

/// 只读校验授权前引导页渲染数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyGuidePageData {
    pub bot_name: String,
    pub bot_id: String,
    pub masked_openid: String,
    pub is_group: bool,
    pub scopes: Vec<String>,
    pub public_repos_min: u32,
    pub recent_days: u32,
    pub recent_activity_min: u32,
    pub target_repos: Vec<String>,
    pub authorize_url: String,
    pub expires_in_secs: u64,
}

/// 只读校验结果页渲染数据（同时覆盖私聊直连、群聊通过含 6 位短码、未达标含仓库链接）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResultPageData {
    pub bot_name: String,
    pub masked_openid: String,
    pub is_group: bool,
    pub public_repos_min: u32,
    pub recent_activity_min: u32,
    pub record: GithubVerifyRecord,
    pub short_code: Option<String>,
    pub command_prefix: String,
    pub short_code_ttl_secs: u64,
    pub short_code_expires_at_unix: Option<i64>,
    pub max_attempts: u32,
}

/// 渲染只读 GitHub 校验授权前引导页。
#[must_use]
pub fn render_verify_guide_page(data: &VerifyGuidePageData) -> String {
    let bot_name = escape_html(&data.bot_name);
    let masked_qq = escape_html(&data.masked_openid);
    let mins = (data.expires_in_secs / 60).max(1);
    let safe_href = sanitize_url(&data.authorize_url).unwrap_or("#");
    let href_esc = escape_html(safe_href);
    let is_placeholder = safe_href == "#";
    let scope_text = if data.scopes.is_empty() {
        "read:user".to_owned()
    } else {
        escape_html(&data.scopes.join(", "))
    };

    let repos_html =
        render_repo_link_list(&data.target_repos, "暂未配置绑定仓库，当前仅按活跃度核验");
    let mode_hint = if is_placeholder {
        "请在 QQ 发送 /gh verify 获取一次性验证链接。".to_owned()
    } else if data.is_group {
        format!("群聊验证 · 通过后生成 6 位确认短码（{mins} 分钟有效）")
    } else {
        format!("私聊验证 · 完成后自动保存核验状态（{mins} 分钟有效）")
    };
    let cta_attr = if is_placeholder {
        r#" aria-disabled="true" onclick="return false""#
    } else {
        ""
    };

    let body = format!(
        r#"<main class="stage">
  <section class="glass-card verify-card is-revealed" aria-labelledby="page-title">
    <div class="glass-sheen" aria-hidden="true"></div>
    <div class="result-pane">
      <div class="connect-pair" aria-hidden="true">
        <span class="brand-circle">
          <svg viewBox="0 0 24 24" fill="currentColor">
            <path d="M12 2C6.48 2 2 6.58 2 12.26c0 4.54 2.87 8.39 6.84 9.75.5.09.68-.22.68-.49 0-.24-.01-.88-.01-1.73-2.78.62-3.37-1.37-3.37-1.37-.45-1.18-1.11-1.49-1.11-1.49-.91-.64.07-.63.07-.63 1 .07 1.53 1.06 1.53 1.06.89 1.57 2.34 1.12 2.91.85.09-.66.35-1.12.63-1.38-2.22-.26-4.56-1.14-4.56-5.07 0-1.12.39-2.03 1.03-2.75-.1-.26-.45-1.3.1-2.71 0 0 .84-.28 2.75 1.05A9.36 9.36 0 0 1 12 6.84c.85 0 1.71.12 2.51.35 1.91-1.33 2.75-1.05 2.75-1.05.55 1.41.2 2.45.1 2.71.64.72 1.03 1.63 1.03 2.75 0 3.94-2.34 4.81-4.57 5.06.36.32.68.94.68 1.9 0 1.37-.01 2.48-.01 2.82 0 .27.18.59.69.49A10.27 10.27 0 0 0 22 12.26C22 6.58 17.52 2 12 2z"></path>
          </svg>
        </span>
        <span class="pulse-dots"><span></span><span></span><span></span></span>
        <span class="brand-circle">QQ</span>
      </div>

      <h1 id="page-title" class="title">验证 GitHub 身份</h1>
      <p class="subtitle">为 {bot_name} 账号 <span class="mono nowrap">{masked_qq}</span> 完成一次性只读核验，满足任意一条即可通过。</p>

      <div class="readonly-bar" role="note">
        <span class="tone-dot" data-tone="success" aria-hidden="true"></span>
        <span>只读核验</span>
        <span class="readonly-sep" aria-hidden="true">·</span>
        <span>无写权限</span>
        <span class="readonly-sep" aria-hidden="true">·</span>
        <span>令牌校验后即销毁</span>
      </div>

      <div class="path-stack" role="group" aria-label="双路径通过规则">
        <div class="path-panel">
          <div class="path-head">
            <span class="path-title"><span class="tone-dot" data-tone="info" aria-hidden="true"></span>路径 A · 活跃开发者</span>
            <span class="path-state">二选一</span>
          </div>
          <p class="path-desc">公开仓库数 ≥ {repos_min}，且近 {recent_days} 天创建的公开 PR 与 Issue 合计 ≥ {act_min} 次。</p>
        </div>

        <div class="path-panel">
          <div class="path-head">
            <span class="path-title"><span class="tone-dot" data-tone="neutral" aria-hidden="true"></span>路径 B · 绑定仓库贡献</span>
            <span class="path-state">{repo_count} 个仓库</span>
          </div>
          <p class="path-desc">在以下任一仓库完成 Star、提交 PR 或开启 Issue 即可直接通过。</p>
          {repos_html}
        </div>
      </div>

      <a id="github-auth-cta" class="btn btn-primary" href="{href_esc}" rel="noreferrer noopener"{cta_attr}>
        <svg class="btn-spinner" viewBox="0 0 24 24" aria-hidden="true">
          <circle cx="12" cy="12" r="9" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-dasharray="38 22"></circle>
        </svg>
        <span data-btn-text>使用 GitHub 验证</span>
        <svg class="btn-arrow" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M5 12h14"></path>
          <path d="M13 6l6 6-6 6"></path>
        </svg>
      </a>

      <p class="hint-note">{mode_hint}</p>
      <div class="card-foot">
        <span>申请权限 <span class="mono">{scope_text}</span></span>
        <span class="nowrap">零令牌落盘</span>
      </div>
    </div>
  </section>
</main>"#,
        repos_min = data.public_repos_min,
        recent_days = data.recent_days,
        act_min = data.recent_activity_min,
        repo_count = data.target_repos.len(),
    );

    render_shell_with_css("验证 GitHub 身份 · Hx-qqbot", VERIFY_CSS, &body)
}

/// 渲染只读 GitHub 校验结果页（内置 ~1.1s 类 ChatGPT 三步递进校验动画）。
#[must_use]
pub fn render_verify_result_page(data: &VerifyResultPageData) -> String {
    let rec = &data.record;
    let login = escape_html(&rec.github_login);
    let masked_qq = escape_html(&data.masked_openid);
    let avatar = render_avatar(rec.avatar_url.as_deref(), &rec.github_login);
    let recent_total = rec.recent_pr_count.saturating_add(rec.recent_issue_count);

    let (badge_html, title_text, subtitle_text, page_title) = if rec.passed {
        let reason_line = match rec.pass_reason {
            VerifyPassReason::Both => "已同时满足活跃开发者与绑定仓库条件，令牌已销毁。",
            VerifyPassReason::ActiveDeveloper => "已满足公开仓库与近期活跃度条件，令牌已销毁。",
            VerifyPassReason::BoundRepoContributor => "已命中绑定仓库贡献记录，令牌已销毁。",
            VerifyPassReason::None => "核验完成，令牌已销毁。",
        };
        let badge = r#"<div class="status-circle tone-success" aria-hidden="true">
        <span class="ripple-once"></span>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path class="draw-check" d="M5.5 12.8l4.2 4.2L18.5 8"></path>
        </svg>
      </div>"#;
        let t = if data.short_code.is_some() {
            "核验通过"
        } else {
            "验证已完成"
        };
        (badge, t, reason_line, "核验通过 · Hx-qqbot")
    } else {
        let badge = r#"<div class="status-circle tone-danger shake-micro" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round">
          <path class="draw-x-1" d="M7.5 7.5l9 9"></path>
          <path class="draw-x-2" d="M16.5 7.5l-9 9"></path>
        </svg>
      </div>"#;
        (
            badge,
            "暂未达标",
            "尚未满足任一核验条件，只读令牌已即时销毁。可先 Star 或提 PR 后重新验证。",
            "暂未达标 · Hx-qqbot",
        )
    };

    let path_a_tone = if rec.path_a_passed {
        "success"
    } else {
        "neutral"
    };
    let path_a_state = if rec.path_a_passed {
        "已达标"
    } else {
        "未达标"
    };
    let path_b_tone = if rec.path_b_passed {
        "success"
    } else {
        "neutral"
    };
    let path_b_state = if rec.path_b_passed {
        format!("命中 {} 个", rec.matched_repos.len())
    } else if rec.checked_repos.is_empty() {
        "未配置".to_owned()
    } else {
        "未命中".to_owned()
    };

    let path_b_detail = if !rec.matched_repos.is_empty() {
        let mut rows = String::from(r#"<div class="repo-list">"#);
        for m in &rec.matched_repos {
            let slug = escape_html(&m.repo);
            let mut tags = Vec::new();
            if m.starred {
                tags.push("Star".to_owned());
            }
            if m.pr_count > 0 {
                tags.push(format!("{} PR", m.pr_count));
            }
            if m.issue_count > 0 {
                tags.push(format!("{} Issue", m.issue_count));
            }
            let meta = escape_html(&tags.join(" · "));
            let raw_url = format!("https://github.com/{}", m.repo);
            if let Some(safe) = sanitize_url(&raw_url) {
                let _ = write!(
                    rows,
                    r#"<a class="repo-row" href="{href}" target="_blank" rel="noreferrer noopener"><span class="repo-slug">{slug}</span><span class="repo-meta">{meta}</span></a>"#,
                    href = escape_html(safe),
                );
            }
        }
        rows.push_str("</div>");
        rows
    } else if !rec.passed && !rec.checked_repos.is_empty() {
        render_repo_link_list(&rec.checked_repos, "暂未配置绑定仓库")
    } else if rec.checked_repos.is_empty() {
        r#"<p class="path-desc">当前未配置绑定仓库白名单。</p>"#.to_owned()
    } else {
        format!(
            r#"<p class="path-desc">已检查 {} 个绑定仓库，暂无 Star、PR 或 Issue 记录。</p>"#,
            rec.checked_repos.len()
        )
    };

    let action_section = if let Some(raw_code) = data.short_code.as_deref() {
        let prefix = data.command_prefix.trim();
        let full_cmd = format!("{prefix} {raw_code}");
        let full_cmd_esc = escape_html(&full_cmd);
        let mut digits = String::new();
        for (idx, ch) in raw_code.chars().take(6).enumerate() {
            let d = escape_html(&ch.to_string());
            let delay = idx * 45;
            let _ = write!(
                digits,
                r#"<span class="code-digit" style="animation-delay:{delay}ms">{d}</span>"#
            );
        }
        let exp_attr = data
            .short_code_expires_at_unix
            .map_or_else(String::new, |u| format!(r#" data-expires-unix="{u}""#));
        let ttl = data.short_code_ttl_secs;
        let max_att = data.max_attempts;
        format!(
            r#"<div class="code-block-compact">
        <p class="code-block-label">复制下方 6 位短码并在 QQ 发送以完成归属确认</p>
        <div id="code-panel" class="code-panel" role="button" tabindex="0" data-copy="{full_cmd_esc}" aria-label="点击复制确认指令">
          <div class="code-grid">{digits}</div>
          <div class="ttl-track"><div id="ttl-bar" class="ttl-bar"></div></div>
          <div class="ttl-meta">
            <span id="ttl-label">剩余 <strong id="ttl-timer" class="mono" data-ttl-secs="{ttl}"{exp_attr}>--:--</strong></span>
            <span class="nowrap">限试 {max_att} 次</span>
          </div>
        </div>
      </div>
      <div class="btn-stack">
        <button id="copy-cmd-btn" type="button" class="btn btn-primary" data-copy="{full_cmd_esc}" data-label-default="复制确认指令" data-label-copied="已复制指令">
          <span class="btn-icon" aria-hidden="true">
            <svg class="ic-copy" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
            <svg class="ic-check" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 13l4 4L19 7"></path></svg>
          </span>
          <span data-btn-text>复制确认指令</span>
        </button>
      </div>
      <p id="expired-hint" class="hint-note danger hidden">短码已过期，请返回 QQ 重新发送 /gh verify。</p>"#
        )
    } else if rec.passed {
        r#"<button id="close-page-btn" type="button" class="btn btn-primary">完成</button>
      <p class="hint-note">可关闭此页面并返回 QQ 使用 /gh check 查看状态。</p>"#
            .to_owned()
    } else {
        r#"<button id="close-page-btn" type="button" class="btn btn-primary">返回 QQ 重新验证</button>
      <p class="hint-note">完成 Star 或提交 PR/Issue 后，在 QQ 发送 /gh verify 即可重新核验。</p>"#
            .to_owned()
    };

    let step2 = format!("检查公开仓库与近 {} 天活跃度", rec.recent_days);
    let step2_esc = escape_html(&step2);
    let body = format!(
        r#"<main class="stage">
  <section class="glass-card verify-card is-verifying" data-verify="true" data-step-1="核验 GitHub 账号" data-step-2="{step2_esc}" data-step-3="核对绑定仓库 Star / PR / Issue" aria-labelledby="page-title">
    <div class="glass-sheen" aria-hidden="true"></div>
    <div class="verify-pane" role="status" aria-live="polite">
      <div class="spinner-wrap" aria-hidden="true">
        <span class="spinner-ring-pulse"></span>
        <span class="spinner-badge">
          <svg class="spinner-svg" viewBox="0 0 24 24">
            <circle class="spinner-track" cx="12" cy="12" r="9.5"></circle>
            <circle class="spinner-arc" cx="12" cy="12" r="9.5"></circle>
          </svg>
        </span>
      </div>
      <p id="verify-caption" class="verify-caption">核验 GitHub 账号</p>
      <ol class="vstep-list" aria-hidden="true">
        <li class="vstep is-active" data-vstep="0"><span class="vstep-ind"></span><span>核验 GitHub 账号</span></li>
        <li class="vstep" data-vstep="1"><span class="vstep-ind"></span><span>{step2_esc}</span></li>
        <li class="vstep" data-vstep="2"><span class="vstep-ind"></span><span>核对绑定仓库 Star / PR / Issue</span></li>
      </ol>
    </div>

    <div class="result-pane">
      {badge_html}
      <h1 id="page-title" class="title">{title_text}</h1>
      <p class="subtitle">{subtitle_text}</p>

      <div class="viewer-pill" role="group" aria-label="核验账号">
        <div class="viewer-left">
          {avatar}
          <div style="min-width:0;text-align:left">
            <div class="viewer-login">@{login}</div>
            <div class="viewer-sub">GitHub · <span class="mono nowrap">UID {gid}</span></div>
          </div>
        </div>
        <span class="repo-meta mono nowrap">{masked_qq}</span>
      </div>

      <div class="path-stack">
        <div class="path-panel" data-passed="{pa}">
          <div class="path-head">
            <span class="path-title"><span class="tone-dot" data-tone="{path_a_tone}" aria-hidden="true"></span>路径 A · 活跃开发者</span>
            <span class="path-state">{path_a_state}</span>
          </div>
          <p class="path-desc">要求公开仓 ≥ {repos_min}，近 {recent_days} 天 PR + Issue ≥ {act_min}（当前 {recent_total}）。</p>
          <div class="metric-grid">
            <div class="metric-cell"><span class="metric-val">{pub_repos}</span><span class="metric-lbl">公开仓库</span></div>
            <div class="metric-cell"><span class="metric-val">{prs}</span><span class="metric-lbl">近 {recent_days} 天 PR</span></div>
            <div class="metric-cell"><span class="metric-val">{issues}</span><span class="metric-lbl">近 {recent_days} 天 Issue</span></div>
          </div>
        </div>

        <div class="path-panel" data-passed="{pb}">
          <div class="path-head">
            <span class="path-title"><span class="tone-dot" data-tone="{path_b_tone}" aria-hidden="true"></span>路径 B · 绑定仓库</span>
            <span class="path-state">{path_b_state}</span>
          </div>
          {path_b_detail}
        </div>
      </div>

      {action_section}

      <div class="card-foot">
        <span>只读令牌已销毁</span>
        <span class="mono nowrap">UID {gid}</span>
      </div>
    </div>
  </section>
  <button id="replay-verify-btn" type="button" class="replay-link">重新校验</button>
</main>"#,
        gid = rec.github_id,
        pa = rec.path_a_passed,
        pb = rec.path_b_passed,
        repos_min = data.public_repos_min,
        recent_days = rec.recent_days,
        act_min = data.recent_activity_min,
        pub_repos = rec.public_repos,
        prs = rec.recent_pr_count,
        issues = rec.recent_issue_count,
    );

    render_shell_with_css(page_title, VERIFY_CSS, &body)
}

/// 渲染 `github_verify.enabled = false` 时的磨砂玻璃停用提示页。
#[must_use]
pub fn render_verify_disabled_page(bot_name: &str) -> String {
    let name_esc = escape_html(bot_name);
    let body = format!(
        r#"<main class="stage">
  <section class="glass-card is-revealed" aria-labelledby="page-title">
    <div class="glass-sheen" aria-hidden="true"></div>
    <div class="result-pane">
      <div class="status-circle" aria-hidden="true">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="12" cy="12" r="9"></circle>
          <path d="M12 8v4M12 16h.01"></path>
        </svg>
      </div>
      <h1 id="page-title" class="title">只读校验暂未启用</h1>
      <p class="subtitle">{name_esc} 尚未开启 GitHub 只读身份与活跃度校验通道，请联系管理员在配置中启用 <span class="mono">[github_verify]</span>。</p>
      <button id="close-page-btn" type="button" class="btn btn-primary">关闭页面</button>
      <div class="card-foot">
        <span>独立只读通道</span>
        <span class="nowrap">未启用</span>
      </div>
    </div>
  </section>
</main>"#
    );
    render_shell_with_css("只读校验暂未启用 · Hx-qqbot", VERIFY_CSS, &body)
}

fn render_repo_link_list(repos: &[String], empty_hint: &str) -> String {
    if repos.is_empty() {
        return format!(r#"<p class="path-desc">{}</p>"#, escape_html(empty_hint));
    }
    let mut out = String::from(r#"<div class="repo-list">"#);
    for repo in repos {
        let slug = escape_html(repo);
        let raw_url = format!("https://github.com/{repo}");
        if let Some(safe) = sanitize_url(&raw_url) {
            let _ = write!(
                out,
                r#"<a class="repo-row" href="{href}" target="_blank" rel="noreferrer noopener"><span class="repo-slug">{slug}</span><span class="repo-meta">前往 ↗</span></a>"#,
                href = escape_html(safe),
            );
        }
    }
    out.push_str("</div>");
    out
}
