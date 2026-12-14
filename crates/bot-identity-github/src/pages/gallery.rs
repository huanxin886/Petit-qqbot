//! QQ 官方消息卡片透明磨砂玻璃预览画廊（无顶部/左侧粗彩条，使用 7px 语义小圆点与滑动玻璃切换器）。

use std::fmt::Write as _;

use qq_official_types::{
    ActionType, ButtonPermission, ButtonStyle, CardButton, CardSpec, CardTone,
};

use super::{GalleryCardItem, escape_html, render_shell, sanitize_url};

/// 5. 渲染 QQ 官方消息卡片透明磨砂玻璃预览画廊（支持亮/暗双主题、滑动 pill 视图切换与并排降级对比）。
#[must_use]
pub fn render_card_gallery_page(cards: &[GalleryCardItem]) -> String {
    let mut grid_html = String::new();
    for item in cards {
        let tone_name = tone_key(item.spec.tone);
        let guard_html = match item.spec.validate_enterprise() {
            Ok(w) if w.is_empty() => r#"<span class="guard-tag">0 warn</span>"#.to_owned(),
            Ok(w) => format!(r#"<span class="guard-tag">{} warn</span>"#, w.len()),
            Err(_) => r#"<span class="guard-tag">invalid</span>"#.to_owned(),
        };

        let rich_bubble = render_qq_card_bubble(&item.spec, tone_name);
        let plain_text = escape_html(&item.spec.render_plain_text());
        let label = escape_html(&item.label);
        let scenario = escape_html(&item.scenario);
        let bot_name = escape_html(&item.bot_name);
        let ts = escape_html(&item.timestamp_label);

        let _ = write!(
            grid_html,
            r#"<article class="showcase-item">
  <header class="showcase-head">
    <span class="showcase-title"><span class="tone-dot" data-tone="{tone_name}" aria-hidden="true"></span><span>{label}</span></span>
    <span class="showcase-meta"><span>{scenario}</span>{guard_html}</span>
  </header>
  <div class="showcase-body">
    <div class="pane-rich">
      <div class="pane-label">Native Markdown</div>
      <div class="qq-msg-row">
        <span class="qq-bot-avatar" aria-hidden="true">HX</span>
        <div class="qq-msg-col">
          <div class="qq-sender"><span>{bot_name}</span><span class="qq-bot-tag">BOT</span><span>{ts}</span></div>
          {rich_bubble}
        </div>
      </div>
    </div>
    <div class="pane-plain">
      <div class="pane-label">纯文本降级</div>
      <div class="qq-msg-row">
        <span class="qq-bot-avatar" aria-hidden="true">HX</span>
        <div class="qq-msg-col">
          <div class="qq-sender"><span>{bot_name}</span><span class="qq-bot-tag">TEXT</span><span>{ts}</span></div>
          <pre class="qq-plain-pre">{plain_text}</pre>
        </div>
      </div>
    </div>
  </div>
</article>"#
        );
    }

    let body = format!(
        r#"<main class="gallery-stage">
  <header class="gallery-hero">
    <div>
      <h1>QQ 消息卡片预览</h1>
      <p>模拟亮/暗聊天气泡展示五段式卡片、按钮分级与纯文本降级效果。</p>
    </div>
    <div id="gallery-segmented" class="segmented" role="tablist" aria-label="渲染视图切换">
      <span id="seg-thumb" class="seg-thumb" aria-hidden="true"></span>
      <button type="button" class="seg-btn active" role="tab" aria-selected="true" data-gallery-view="rich">卡片</button>
      <button type="button" class="seg-btn" role="tab" aria-selected="false" data-gallery-view="plain">纯文本</button>
      <button type="button" class="seg-btn" role="tab" aria-selected="false" data-gallery-view="compare">对比</button>
    </div>
  </header>

  <section id="gallery-grid" class="gallery-grid" data-view="rich">
    {grid_html}
  </section>
</main>"#
    );

    render_shell("QQ 消息卡片预览 · Hx-qqbot", true, &body)
}

/// 生成涵盖 PR Opened / PR Merged / CI Failed / System Status / 高危 Merge 二次确认 / 降级摘要的 6 张标准示例卡片。
#[must_use]
pub fn sample_gallery_cards() -> Vec<GalleryCardItem> {
    let pr_opened = CardSpec::builder("Add Ed25519 webhook skew check")
        .tone(CardTone::Info)
        .eyebrow("example-org/petit-qqbot · #r12")
        .badge("OPEN")
        .summary_quote("拒绝超过 ±300s 的重放 Webhook 请求，并保留原始字节验签。")
        .code_field("Branch", "feat/webhook-skew -> main")
        .field("Author", "@example-user")
        .code_field("Diff", "+142 / -18 · 4 files")
        .body("已完成 14 项边界测试，覆盖签名长度异常、未来时间戳与多 Bot AppID 隔离。")
        .footnote("2026-12-07 18:10 · #r12")
        .action_row(vec![
            CardButton::callback("approve", "Approve", "gh:approve:#r12")
                .primary()
                .plain_hint("/gh approve #r12"),
            CardButton::callback("reply", "快速回复", "gh:reply:#r12")
                .outline()
                .plain_hint("/gh r #r12 <内容>"),
            CardButton::link(
                "open",
                "查看 PR",
                "https://github.com/example-org/petit-qqbot/pull/12",
            )
            .secondary(),
        ])
        .action_row(vec![
            CardButton::callback("merge", "Merge", "gh:merge:#r12")
                .danger()
                .plain_hint("/gh merge #r12 squash"),
            CardButton::callback("close", "Close", "gh:close:#r12")
                .danger()
                .plain_hint("/gh close #r12"),
        ])
        .build();

    let pr_merged = CardSpec::builder("Fix race condition in TokenRefresher")
        .tone(CardTone::Merged)
        .eyebrow("example-org/petit-qqbot · #r11")
        .badge("MERGED")
        .summary_quote("引入 singleflight 互斥刷新，消除过期临界点的重复 token 请求。")
        .code_field("Commit", "a94f2c1")
        .field("Merged by", "@example-user")
        .code_field("Strategy", "squash")
        .footnote("2026-12-07 17:45 · #r11")
        .action_row(vec![
            CardButton::link(
                "view",
                "查看 Commit",
                "https://github.com/example-org/petit-qqbot",
            )
            .outline(),
        ])
        .build();

    let ci_failed = CardSpec::builder("Rust CI · clippy --all-targets")
        .tone(CardTone::Danger)
        .eyebrow("example-org/petit-qqbot · #r14")
        .badge("FAILED")
        .summary_quote("作业 lint-windows-msrv 在 Rust 1.85.0 下失败（耗时 1m 42s）。")
        .code_field("Branch", "fix/media-cache")
        .code_field("SHA", "7c31b0e")
        .field("Workflow", "ci.yml #208")
        .body("error: incompatible_msrv in crates/bot-core/src/media.rs:118")
        .footnote("2026-12-07 18:02 · #r14")
        .action_row(vec![
            CardButton::link("logs", "查看日志", "https://github.com/example-org/petit-qqbot")
                .outline(),
            CardButton::callback("comment", "评论定位", "gh:reply:#r14")
                .secondary()
                .plain_hint("/gh r #r14 <说明>"),
        ])
        .build();

    let sys_status = CardSpec::builder("运行状态正常")
        .tone(CardTone::Success)
        .eyebrow("Hx-qqbot · main")
        .badge("ONLINE")
        .summary_quote("2 个 Bot 网关在线，SQLite WAL 与 Sidecar 心跳正常。")
        .code_field("Version", "0.1.0 (MSRV 1.85)")
        .code_field("Plugins", "2 running / 0 failed")
        .code_field("Quota", "2/4 monthly · inbox 0")
        .code_field("Uptime", "14d 06h 22m")
        .footnote("2026-12-07 18:15 UTC")
        .action_row(vec![
            CardButton::command("refresh", "刷新状态", "/status").secondary(),
        ])
        .build();

    let confirm_merge = CardSpec::builder("确认合并 PR #12？")
        .tone(CardTone::Danger)
        .eyebrow("二次确认 · example-org/petit-qqbot")
        .badge("CONFIRM")
        .summary_quote("此操作不可撤销，将以 @example-user 的身份执行合并。")
        .code_field("Target", "example-org/petit-qqbot#12")
        .code_field("Method", "squash")
        .code_field("Valid", "300s · 仅发起者可点")
        .footnote("cfm_8f1c…9a2e · 一次性有效")
        .action_row(vec![
            CardButton::callback("do_merge", "确认合并", "gh:confirm:cfm_demo")
                .danger()
                .permission(ButtonPermission {
                    permission_type: qq_official_types::message::PermissionType::SpecifyUsers,
                    specify_role_ids: vec![],
                    specify_user_ids: vec!["USER_OWNER_01".to_owned()],
                })
                .plain_hint("/gh merge #r12 squash --confirm cfm_demo"),
            CardButton::callback("cancel", "取消", "gh:cancel:cfm_demo").secondary(),
        ])
        .build();

    let digest_fallback = CardSpec::builder("3 条聚合通知摘要")
        .tone(CardTone::Warning)
        .eyebrow("github · 摘要推送")
        .badge("3 ITEMS")
        .summary_quote("本月群主动推送额度已用 3/4，已合并 60 秒内动态。")
        .body(
            "1. #r12 PR opened — Add Ed25519 webhook skew check\n2. #r13 Comment — 确认 Windows env_clear 保留 SYSTEMROOT\n3. #r14 CI failed — clippy --all-targets",
        )
        .footnote("超额通知将自动转存 /gh inbox")
        .action_row(vec![
            CardButton::command("inbox", "查看待读箱", "/gh inbox").outline(),
        ])
        .build();

    vec![
        GalleryCardItem {
            label: "PR 已开启".to_owned(),
            scenario: "style 4/1/0/3".to_owned(),
            bot_name: "Hx-qqbot".to_owned(),
            timestamp_label: "18:10".to_owned(),
            spec: pr_opened,
        },
        GalleryCardItem {
            label: "PR 已合并".to_owned(),
            scenario: "Merged".to_owned(),
            bot_name: "Hx-qqbot".to_owned(),
            timestamp_label: "17:45".to_owned(),
            spec: pr_merged,
        },
        GalleryCardItem {
            label: "CI 构建失败".to_owned(),
            scenario: "Danger".to_owned(),
            bot_name: "Hx-qqbot".to_owned(),
            timestamp_label: "18:02".to_owned(),
            spec: ci_failed,
        },
        GalleryCardItem {
            label: "宿主状态".to_owned(),
            scenario: "Success".to_owned(),
            bot_name: "Hx-qqbot".to_owned(),
            timestamp_label: "18:15".to_owned(),
            spec: sys_status,
        },
        GalleryCardItem {
            label: "高危操作确认".to_owned(),
            scenario: "SpecifyUsers".to_owned(),
            bot_name: "Hx-qqbot".to_owned(),
            timestamp_label: "18:16".to_owned(),
            spec: confirm_merge,
        },
        GalleryCardItem {
            label: "配额聚合摘要".to_owned(),
            scenario: "Digest".to_owned(),
            bot_name: "Hx-qqbot".to_owned(),
            timestamp_label: "18:18".to_owned(),
            spec: digest_fallback,
        },
    ]
}

fn render_qq_card_bubble(spec: &CardSpec, tone_name: &str) -> String {
    let mut inner = String::new();
    if let Some(eyebrow) = spec
        .eyebrow
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(
            inner,
            r#"<div class="qq-eyebrow">{}</div>"#,
            escape_html(eyebrow)
        );
    }

    let badge_html = spec
        .badge
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|b| format!(r#"<span class="qq-badge">{}</span>"#, escape_html(b)))
        .unwrap_or_default();

    let _ = write!(
        inner,
        r#"<div class="qq-header"><span class="tone-dot" data-tone="{tone_name}" aria-hidden="true"></span><span class="qq-title">{}</span>{badge_html}</div>"#,
        escape_html(spec.title.trim()),
    );

    if let Some(quote) = spec
        .summary_quote
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(
            inner,
            r#"<blockquote class="qq-quote">{}</blockquote>"#,
            escape_html(quote)
        );
    }

    if !spec.fields.is_empty() {
        inner.push_str(r#"<div class="qq-fields">"#);
        for f in &spec.fields {
            let val_html = if f.code {
                format!("<code>{}</code>", escape_html(&f.value))
            } else {
                escape_html(&f.value)
            };
            let _ = write!(
                inner,
                r#"<span class="qq-field-key">{}</span><span class="qq-field-val">{val_html}</span>"#,
                escape_html(&f.key)
            );
        }
        inner.push_str("</div>");
    }

    if let Some(body) = spec
        .body_markdown
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(inner, r#"<div class="qq-body">{}</div>"#, escape_html(body));
    }

    if let Some(footnote) = spec
        .footnote
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(
            inner,
            r#"<div class="qq-footnote">{}</div>"#,
            escape_html(footnote)
        );
    }

    let mut kb_html = String::new();
    if !spec.actions.is_empty() {
        kb_html.push_str(r#"<div class="qq-keyboard">"#);
        for row in &spec.actions {
            kb_html.push_str(r#"<div class="qq-kb-row">"#);
            for btn in row {
                let style_cls = match btn.style {
                    ButtonStyle::Secondary => "style-0",
                    ButtonStyle::Outline => "style-1",
                    ButtonStyle::Danger => "style-3",
                    ButtonStyle::Primary => "style-4",
                };
                let suffix = match btn.action_type {
                    ActionType::Link => r#"<span class="qq-kb-lock">↗</span>"#,
                    ActionType::Callback if !btn.permission.specify_user_ids.is_empty() => {
                        r#"<span class="qq-kb-lock">· 仅本人</span>"#
                    }
                    _ => "",
                };
                let label_esc = escape_html(&btn.label);
                let title_hint = escape_html(&format!(
                    "style={} · {:?} · {}",
                    btn.style.as_u8(),
                    btn.action_type,
                    btn.data
                ));
                if btn.action_type == ActionType::Link {
                    let href = escape_html(sanitize_url(&btn.data).unwrap_or("#"));
                    let _ = write!(
                        kb_html,
                        r#"<a class="qq-kb-btn {style_cls}" href="{href}" title="{title_hint}" rel="noopener noreferrer">{label_esc}{suffix}</a>"#
                    );
                } else {
                    let _ = write!(
                        kb_html,
                        r#"<span class="qq-kb-btn {style_cls}" title="{title_hint}">{label_esc}{suffix}</span>"#
                    );
                }
            }
            kb_html.push_str("</div>");
        }
        kb_html.push_str("</div>");
    }

    format!(r#"<div class="qq-bubble">{inner}</div>{kb_html}"#)
}

const fn tone_key(tone: CardTone) -> &'static str {
    match tone {
        CardTone::Neutral => "neutral",
        CardTone::Info => "info",
        CardTone::Success => "success",
        CardTone::Warning => "warning",
        CardTone::Danger => "danger",
        CardTone::Merged => "merged",
    }
}
