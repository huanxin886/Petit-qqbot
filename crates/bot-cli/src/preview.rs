//! `hx-qqbot-cli export-preview` 离线导出 8 个磨砂玻璃风预览页与导航索引页 `index.html`。

use std::path::Path;

use bot_identity_github::{
    BindGuidePageData, BindSuccessPageData, ErrorPageData, ErrorPageKind, ShortCodePageData,
    VerifyGuidePageData, VerifyResultPageData, render_bind_guide_page, render_bind_success_page,
    render_card_gallery_page, render_error_page, render_short_code_page, render_verify_guide_page,
    render_verify_result_page, sample_gallery_cards,
};
use bot_rpc_schema::{GithubVerifyRecord, GithubVerifyRepoMatch, VerifyPassReason};
use chrono::{SecondsFormat, Utc};

/// 将全部 9 个静态 HTML 文件（`index.html` + 8 个预览页）写入 `out_dir`。
pub fn export_all_previews(out_dir: &Path) -> Result<Vec<String>, std::io::Error> {
    std::fs::create_dir_all(out_dir)?;

    let guide = render_bind_guide_page(&BindGuidePageData {
        bot_name: "Hx-qqbot".to_owned(),
        bot_id: "main".to_owned(),
        masked_openid: "OPEN…8F2A".to_owned(),
        is_group: true,
        scopes: vec!["read:user".to_owned(), "repo".to_owned()],
        authorize_url: "https://github.com/login/oauth/authorize?client_id=DEMO_CLIENT".to_owned(),
        expires_in_secs: 300,
    });

    let short_code = render_short_code_page(&ShortCodePageData {
        github_login: "example-user".to_owned(),
        avatar_url: None,
        bot_id: "main".to_owned(),
        short_code: "482913".to_owned(),
        command_prefix: "/github confirm".to_owned(),
        ttl_secs: 300,
        expires_at_unix: Utc::now().timestamp() + 300,
        max_attempts: 5,
    });

    let success = render_bind_success_page(&BindSuccessPageData {
        github_login: "example-user".to_owned(),
        github_id: 1024886,
        avatar_url: None,
        bot_id: "main".to_owned(),
        masked_openid: "OPEN…8F2A".to_owned(),
        scopes: vec!["read:user".to_owned(), "repo".to_owned()],
        auto_close_secs: 15,
    });

    let error = render_error_page(&ErrorPageData {
        kind: ErrorPageKind::StateExpired,
        title_override: None,
        detail_override: None,
        request_id: "req_a94f2c108e7b".to_owned(),
    });

    let now = Utc::now();
    let now_iso = now.to_rfc3339_opts(SecondsFormat::Secs, true);
    let sample_repos = vec![
        "example-org/petit-qqbot".to_owned(),
        "example-org/example-repo".to_owned(),
    ];

    let verify_guide = render_verify_guide_page(&VerifyGuidePageData {
        bot_name: "Hx-qqbot".to_owned(),
        bot_id: "main".to_owned(),
        masked_openid: "OPEN…8F2A".to_owned(),
        is_group: true,
        scopes: vec!["read:user".to_owned()],
        public_repos_min: 1,
        recent_days: 14,
        recent_activity_min: 2,
        target_repos: sample_repos.clone(),
        authorize_url:
            "https://github.com/login/oauth/authorize?client_id=DEMO_VERIFY&scope=read%3Auser"
                .to_owned(),
        expires_in_secs: 300,
    });

    let verify_pass = render_verify_result_page(&VerifyResultPageData {
        bot_name: "Hx-qqbot".to_owned(),
        masked_openid: "OPEN…8F2A".to_owned(),
        is_group: true,
        public_repos_min: 1,
        recent_activity_min: 2,
        record: GithubVerifyRecord {
            bot_id: "main".to_owned(),
            qq_openid: "OPEN_DEMO_8F2A".to_owned(),
            github_id: 1024886,
            github_login: "example-user".to_owned(),
            avatar_url: None,
            public_repos: 12,
            recent_days: 14,
            recent_pr_count: 3,
            recent_issue_count: 2,
            path_a_passed: true,
            path_b_passed: true,
            passed: true,
            pass_reason: VerifyPassReason::Both,
            checked_repos: sample_repos.clone(),
            matched_repos: vec![GithubVerifyRepoMatch {
                repo: "example-org/petit-qqbot".to_owned(),
                starred: true,
                pr_count: 2,
                issue_count: 1,
            }],
            verified_at: now_iso.clone(),
        },
        short_code: Some("739204".to_owned()),
        command_prefix: "/gh verify-confirm".to_owned(),
        short_code_ttl_secs: 300,
        short_code_expires_at_unix: Some(now.timestamp() + 300),
        max_attempts: 5,
    });

    let verify_fail = render_verify_result_page(&VerifyResultPageData {
        bot_name: "Hx-qqbot".to_owned(),
        masked_openid: "OPEN…3C19".to_owned(),
        is_group: true,
        public_repos_min: 1,
        recent_activity_min: 2,
        record: GithubVerifyRecord {
            bot_id: "main".to_owned(),
            qq_openid: "OPEN_DEMO_3C19".to_owned(),
            github_id: 2048991,
            github_login: "newcomer-dev".to_owned(),
            avatar_url: None,
            public_repos: 1,
            recent_days: 14,
            recent_pr_count: 1,
            recent_issue_count: 0,
            path_a_passed: false,
            path_b_passed: false,
            passed: false,
            pass_reason: VerifyPassReason::None,
            checked_repos: sample_repos,
            matched_repos: Vec::new(),
            verified_at: now_iso,
        },
        short_code: None,
        command_prefix: "/gh verify-confirm".to_owned(),
        short_code_ttl_secs: 300,
        short_code_expires_at_unix: None,
        max_attempts: 5,
    });

    let gallery = render_card_gallery_page(&sample_gallery_cards());
    let index = render_index_hub();

    let files: [(&str, String); 9] = [
        ("index.html", index),
        ("guide.html", guide),
        ("short-code.html", short_code),
        ("success.html", success),
        ("error.html", error),
        ("verify-guide.html", verify_guide),
        ("verify-pass.html", verify_pass),
        ("verify-fail.html", verify_fail),
        ("gallery.html", gallery),
    ];

    let mut written = Vec::with_capacity(files.len());
    for (name, html) in files {
        std::fs::write(out_dir.join(name), html.as_bytes())?;
        written.push(name.to_owned());
    }
    Ok(written)
}

fn render_index_hub() -> String {
    r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>预览索引 · Hx-qqbot</title>
<style>
:root {
  color-scheme: light dark;
  --canvas: #eff1f4;
  --orb-1: rgba(255, 255, 255, 0.92);
  --orb-2: rgba(182, 200, 222, 0.42);
  --orb-3: rgba(216, 209, 202, 0.32);
  --glass-bg: rgba(255, 255, 255, 0.62);
  --glass-hover: rgba(255, 255, 255, 0.76);
  --glass-border: rgba(255, 255, 255, 0.78);
  --glass-inset: rgba(255, 255, 255, 0.92);
  --glass-inner: rgba(15, 23, 42, 0.036);
  --glass-inner-border: rgba(15, 23, 42, 0.08);
  --shadow: inset 0 1px 0 var(--glass-inset), 0 1px 2px rgba(15, 23, 42, 0.03), 0 14px 36px -10px rgba(15, 23, 42, 0.08);
  --fg: #111113;
  --muted: #4b5059;
  --dim: #767c87;
  --cta-bg: #111113;
  --cta-fg: #ffffff;
  --dot-info: #2563eb;
  --dot-success: #16a34a;
  --dot-warning: #d97706;
  --dot-danger: #dc2626;
  --dot-merged: #6d5ce7;
  --dot-neutral: #71717a;
}
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --canvas: #0b0c0e;
    --orb-1: rgba(148, 163, 184, 0.14);
    --orb-2: rgba(113, 113, 122, 0.12);
    --orb-3: rgba(228, 228, 231, 0.07);
    --glass-bg: rgba(24, 25, 28, 0.56);
    --glass-hover: rgba(34, 35, 40, 0.7);
    --glass-border: rgba(255, 255, 255, 0.11);
    --glass-inset: rgba(255, 255, 255, 0.14);
    --glass-inner: rgba(255, 255, 255, 0.05);
    --glass-inner-border: rgba(255, 255, 255, 0.1);
    --shadow: inset 0 1px 0 var(--glass-inset), 0 18px 46px -14px rgba(0, 0, 0, 0.55);
    --fg: #f5f5f7;
    --muted: #a1a4ad;
    --dim: #727680;
    --cta-bg: #f5f5f7;
    --cta-fg: #111113;
    --dot-info: #60a5fa;
    --dot-success: #4ade80;
    --dot-warning: #fbbf24;
    --dot-danger: #f87171;
    --dot-merged: #a78bfa;
    --dot-neutral: #a1a1aa;
  }
}
:root[data-theme="dark"] {
  color-scheme: dark;
  --canvas: #0b0c0e;
  --orb-1: rgba(148, 163, 184, 0.14);
  --orb-2: rgba(113, 113, 122, 0.12);
  --orb-3: rgba(228, 228, 231, 0.07);
  --glass-bg: rgba(24, 25, 28, 0.56);
  --glass-hover: rgba(34, 35, 40, 0.7);
  --glass-border: rgba(255, 255, 255, 0.11);
  --glass-inset: rgba(255, 255, 255, 0.14);
  --glass-inner: rgba(255, 255, 255, 0.05);
  --glass-inner-border: rgba(255, 255, 255, 0.1);
  --shadow: inset 0 1px 0 var(--glass-inset), 0 18px 46px -14px rgba(0, 0, 0, 0.55);
  --fg: #f5f5f7;
  --muted: #a1a4ad;
  --dim: #727680;
  --cta-bg: #f5f5f7;
  --cta-fg: #111113;
  --dot-info: #60a5fa;
  --dot-success: #4ade80;
  --dot-warning: #fbbf24;
  --dot-danger: #f87171;
  --dot-merged: #a78bfa;
  --dot-neutral: #a1a1aa;
}
* { box-sizing: border-box; }
html, body { margin: 0; min-height: 100%; background: var(--canvas); color: var(--fg); overflow-x: hidden; }
body {
  position: relative;
  font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif;
  line-height: 1.55; -webkit-font-smoothing: antialiased;
}
.ambient { position: fixed; inset: 0; z-index: 0; pointer-events: none; overflow: hidden; }
.orb { position: absolute; border-radius: 50%; will-change: transform; }
.orb-a { width: 70vw; height: 70vw; max-width: 820px; max-height: 820px; top: -24%; left: -12%; background: radial-gradient(circle, var(--orb-1) 0%, transparent 68%); animation: dA 24s ease-in-out infinite alternate; }
.orb-b { width: 66vw; height: 66vw; max-width: 760px; max-height: 760px; top: 10%; right: -16%; background: radial-gradient(circle, var(--orb-2) 0%, transparent 66%); animation: dB 28s ease-in-out infinite alternate; }
.orb-c { width: 62vw; height: 62vw; max-width: 720px; max-height: 720px; bottom: -26%; left: 20%; background: radial-gradient(circle, var(--orb-3) 0%, transparent 68%); animation: dC 22s ease-in-out infinite alternate; }
@keyframes dA { to { transform: translate3d(6%, 6%, 0) scale(1.05); } }
@keyframes dB { to { transform: translate3d(-6%, 7%, 0) scale(0.96); } }
@keyframes dC { to { transform: translate3d(5%, -6%, 0) scale(1.04); } }
.noise {
  position: absolute; inset: 0; opacity: 0.022; background-size: 160px 160px;
  background-image: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='160' height='160'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.85' numOctaves='3' stitchTiles='stitch'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E");
}
.wrap { position: relative; z-index: 1; max-width: 920px; margin: 0 auto; padding: 34px 20px 64px; }
header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 26px; }
h1 { margin: 0 0 6px; font-size: 24px; font-weight: 600; letter-spacing: -0.026em; }
p.lead { margin: 0; font-size: 13.5px; color: var(--muted); }
.toggle {
  appearance: none; position: relative; width: 36px; height: 36px; border-radius: 999px; flex-shrink: 0;
  border: 1px solid var(--glass-border); background: var(--glass-bg); box-shadow: var(--shadow);
  -webkit-backdrop-filter: blur(20px) saturate(160%); backdrop-filter: blur(20px) saturate(160%);
  color: var(--muted); display: inline-flex; align-items: center; justify-content: center; cursor: pointer;
  transition: transform 140ms ease, color 160ms ease, background-color 160ms ease;
}
.toggle:hover { background: var(--glass-hover); color: var(--fg); }
.toggle:active { transform: scale(0.93); }
.toggle svg { position: absolute; width: 16px; height: 16px; transition: transform 280ms cubic-bezier(0.22,1,0.36,1), opacity 200ms ease; }
.ic-sun { opacity: 0; transform: rotate(-45deg) scale(0.72); }
.ic-moon { opacity: 1; transform: rotate(0) scale(1); }
:root[data-theme="dark"] .ic-sun { opacity: 1; transform: rotate(0) scale(1); }
:root[data-theme="dark"] .ic-moon { opacity: 0; transform: rotate(45deg) scale(0.72); }
.grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 16px; }
.tile {
  border-radius: 22px; padding: 22px; background: var(--glass-bg);
  border: 1px solid var(--glass-border); box-shadow: var(--shadow);
  -webkit-backdrop-filter: blur(26px) saturate(160%); backdrop-filter: blur(26px) saturate(160%);
  display: flex; flex-direction: column; gap: 10px;
  transition: transform 220ms cubic-bezier(0.22,1,0.36,1), background-color 180ms ease;
}
.tile:hover { background: var(--glass-hover); transform: translateY(-1px); }
.tile.wide { grid-column: 1 / -1; }
.tile-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.tile-title { display: inline-flex; align-items: center; gap: 8px; margin: 0; font-size: 16px; font-weight: 600; letter-spacing: -0.015em; }
.dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
.file-name { font-family: ui-monospace, "SF Mono", Menlo, monospace; font-size: 11px; color: var(--dim); white-space: nowrap; }
.tile p { margin: 0; font-size: 13px; color: var(--muted); flex: 1; }
.links { display: flex; flex-wrap: wrap; gap: 7px; padding-top: 6px; }
.links a {
  text-decoration: none; font-size: 12px; font-weight: 500; padding: 6px 13px;
  border-radius: 999px; border: 1px solid var(--glass-inner-border); color: var(--fg); background: var(--glass-inner);
  transition: transform 140ms ease, background-color 150ms ease;
}
.links a:active { transform: scale(0.96); }
.links a.primary { background: var(--cta-bg); color: var(--cta-fg); border-color: transparent; }
.py-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; padding-top: 4px; }
.py-chip {
  text-decoration: none; color: var(--fg); padding: 10px 12px; border-radius: 14px;
  background: var(--glass-inner); border: 1px solid var(--glass-inner-border);
  display: flex; flex-direction: column; gap: 3px; font-size: 12.5px; font-weight: 500;
  transition: transform 140ms ease, background-color 150ms ease;
}
.py-chip:hover { background: var(--glass-hover); }
.py-chip:active { transform: scale(0.98); }
.py-chip span { font-size: 11px; font-weight: 400; color: var(--dim); font-family: ui-monospace, Menlo, monospace; }
@media (max-width: 680px) { .grid, .py-grid { grid-template-columns: 1fr; } }
@media (prefers-reduced-motion: reduce) { .orb { animation: none; } * { transition-duration: 0.01ms !important; } }
</style>
<script>
(function(){
  var q = new URLSearchParams(location.search).get("theme");
  var t = (q === "light" || q === "dark") ? q : (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
  document.documentElement.setAttribute("data-theme", t);
  document.addEventListener("DOMContentLoaded", function(){
    var b = document.getElementById("theme-toggle");
    if (!b) return;
    b.addEventListener("click", function(){
      var cur = document.documentElement.getAttribute("data-theme");
      document.documentElement.setAttribute("data-theme", cur === "dark" ? "light" : "dark");
    });
  });
})();
</script>
</head>
<body>
<div class="ambient" aria-hidden="true">
  <div class="orb orb-a"></div>
  <div class="orb orb-b"></div>
  <div class="orb orb-c"></div>
  <div class="noise"></div>
</div>
<main class="wrap">
  <header>
    <div>
      <h1>Hx-qqbot 预览中心</h1>
      <p class="lead">支持 <code>?theme=light|dark</code>、<code>?instant=1</code> 直达终态与 <code>?demo=1</code> 动画重播。</p>
    </div>
    <button id="theme-toggle" class="toggle" type="button" aria-label="切换明暗主题" title="切换主题">
      <svg class="ic-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"></circle><path d="M12 2.5v2M12 19.5v2M5.28 5.28l1.42 1.42M17.3 17.3l1.42 1.42M2.5 12h2M19.5 12h2M5.28 18.72l1.42-1.42M17.3 6.7l1.42-1.42"></path></svg>
      <svg class="ic-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M20.5 13.2A8.5 8.5 0 1 1 10.8 3.5a6.7 6.7 0 0 0 9.7 9.7z"></path></svg>
    </button>
  </header>
  <section class="grid">
    <article class="tile">
      <div class="tile-head">
        <h2 class="tile-title"><span class="dot" style="background:var(--dot-info)"></span>授权引导</h2>
        <span class="file-name">guide.html</span>
      </div>
      <p>GitHub 与 QQ 脉冲连接图、极简权限勾选列表与单色胶囊 CTA。</p>
      <div class="links">
        <a class="primary" href="guide.html">打开</a>
        <a href="guide.html?theme=light">浅色</a>
        <a href="guide.html?theme=dark">深色</a>
      </div>
    </article>
    <article class="tile">
      <div class="tile-head">
        <h2 class="tile-title"><span class="dot" style="background:var(--dot-warning)"></span>一次性确认码</h2>
        <span class="file-name">short-code.html</span>
      </div>
      <p>两阶段校验后 6 位玻璃数字格逐格浮现，支持点击复制与倒计时锁定。</p>
      <div class="links">
        <a class="primary" href="short-code.html?demo=1">播放动画</a>
        <a href="short-code.html?theme=light&instant=1">浅色</a>
        <a href="short-code.html?theme=dark&instant=1">深色</a>
      </div>
    </article>
    <article class="tile">
      <div class="tile-head">
        <h2 class="tile-title"><span class="dot" style="background:var(--dot-success)"></span>绑定完成</h2>
        <span class="file-name">success.html</span>
      </div>
      <p>两阶段校验、SVG 对勾描边与单次涟漪，展示精简账号关联行。</p>
      <div class="links">
        <a class="primary" href="success.html?demo=1">播放动画</a>
        <a href="success.html?theme=light&instant=1">浅色</a>
        <a href="success.html?theme=dark&instant=1">深色</a>
      </div>
    </article>
    <article class="tile">
      <div class="tile-head">
        <h2 class="tile-title"><span class="dot" style="background:var(--dot-danger)"></span>校验未通过</h2>
        <span class="file-name">error.html</span>
      </div>
      <p>两阶段校验、× 描边与轻量水平微震，附可复制淡灰参考码。</p>
      <div class="links">
        <a class="primary" href="error.html?demo=1">播放动画</a>
        <a href="error.html?theme=light&instant=1">浅色</a>
        <a href="error.html?theme=dark&instant=1">深色</a>
      </div>
    </article>
    <article class="tile">
      <div class="tile-head">
        <h2 class="tile-title"><span class="dot" style="background:var(--dot-info)"></span>只读校验引导</h2>
        <span class="file-name">verify-guide.html</span>
      </div>
      <p>独立只读通道，零令牌落盘，清晰列出活跃开发者与绑定仓库双路径规则。</p>
      <div class="links">
        <a class="primary" href="verify-guide.html">打开</a>
        <a href="verify-guide.html?theme=light">浅色</a>
        <a href="verify-guide.html?theme=dark">深色</a>
      </div>
    </article>
    <article class="tile">
      <div class="tile-head">
        <h2 class="tile-title"><span class="dot" style="background:var(--dot-success)"></span>校验通过 · 短码</h2>
        <span class="file-name">verify-pass.html</span>
      </div>
      <p>三步递进校验动画（~1.1s）、双路径明细卡与 6 位群聊防抢绑确认短码。</p>
      <div class="links">
        <a class="primary" href="verify-pass.html?demo=1">播放动画</a>
        <a href="verify-pass.html?theme=light&instant=1">浅色</a>
        <a href="verify-pass.html?theme=dark&instant=1">深色</a>
      </div>
    </article>
    <article class="tile wide">
      <div class="tile-head">
        <h2 class="tile-title"><span class="dot" style="background:var(--dot-warning)"></span>校验暂未达标</h2>
        <span class="file-name">verify-fail.html</span>
      </div>
      <p>三步校验动画与轻量微震，展示未达标指标、不签发短码，并附目标仓库直达链接。</p>
      <div class="links">
        <a class="primary" href="verify-fail.html?demo=1">播放动画</a>
        <a href="verify-fail.html?theme=light&instant=1">浅色</a>
        <a href="verify-fail.html?theme=dark&instant=1">深色</a>
      </div>
    </article>
    <article class="tile wide">
      <div class="tile-head">
        <h2 class="tile-title"><span class="dot" style="background:var(--dot-merged)"></span>QQ 消息卡片画廊</h2>
        <span class="file-name">gallery.html</span>
      </div>
      <p>6 张真实 CardSpec 气泡预览，带滑动玻璃切换器（卡片 / 纯文本 / 桌面并排对比）。</p>
      <div class="links">
        <a class="primary" href="gallery.html">卡片视图</a>
        <a href="gallery.html?view=compare">并排对比</a>
        <a href="gallery.html?theme=light">浅色</a>
        <a href="gallery.html?theme=dark">深色</a>
      </div>
    </article>
    <article class="tile wide">
      <div class="tile-head">
        <h2 class="tile-title"><span class="dot" style="background:var(--dot-neutral)"></span>Python 渲染卡片样例</h2>
        <span class="file-name">py-cards/</span>
      </div>
      <p>由 <code>plugins/utility-py</code> 导出的 2x Retina PNG 与矢量 SVG 亮/暗样例。</p>
      <div class="py-grid">
        <a class="py-chip" href="py-cards/pr-merged-light.png">PR Merged · 浅色<span>png / 2x</span></a>
        <a class="py-chip" href="py-cards/pr-merged-dark.png">PR Merged · 深色<span>png / 2x</span></a>
        <a class="py-chip" href="py-cards/api-status-online-light.png">API Status · 浅色<span>png / 2x</span></a>
        <a class="py-chip" href="py-cards/api-status-online-dark.png">API Status · 深色<span>png / 2x</span></a>
        <a class="py-chip" href="py-cards/hitokoto-quote-light.png">一言卡片 · 浅色<span>png / 2x</span></a>
        <a class="py-chip" href="py-cards/hitokoto-quote-dark.png">一言卡片 · 深色<span>png / 2x</span></a>
      </div>
      <div class="links">
        <a href="py-cards/">浏览全部 PNG / SVG 目录</a>
      </div>
    </article>
  </section>
</main>
</body>
</html>
"#
    .to_owned()
}
