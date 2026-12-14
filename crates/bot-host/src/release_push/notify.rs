//! 发版通知渲染（PNG 卡片 + Markdown 按钮）与文件消息发送。

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use bot_core::proactive_period_key;
use bot_rpc_schema::{MessageBody, QqSendParams};
use chrono::Utc;
use qq_official_types::{
    CardButton, CardImage, CardSpec, CardTone, FileType, KeyboardPayload, MarkdownPayload,
    MediaRef, MessageTarget, MsgType, RenderMode, SendMessageRequest,
};
use serde::Serialize;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use super::github::GithubRelease;
use super::report::ErrorReport;
use crate::state::HostState;

const RENDER_TIMEOUT: Duration = Duration::from_secs(15);
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const IMAGE_BODY_MAX_CHARS: usize = 3600;

/// 文字/卡片通知送达结果。
pub(crate) struct TextOutcome {
    pub sent: bool,
    pub uncertain: bool,
    pub msg_id: Option<String>,
    pub defanged: bool,
    pub errors: Vec<ErrorReport>,
}

/// 传给 `gh_card_renderer.py` 的 Release 图像载荷（不含产物清单）。
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ReleaseImagePayload {
    pub kind: String,
    pub repo: String,
    pub title: String,
    pub state_label: String,
    pub tone: String,
    pub author: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    pub tag_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub timestamp: String,
    pub style: String,
}

/// 准备好的发版通知（主路为 PNG 图片 + Markdown 按钮，降级依次为纯 Markdown 卡片与去活化纯文本）。
pub(crate) struct PreparedReleaseNotice {
    pub image_markdown: Option<(MarkdownPayload, Option<KeyboardPayload>)>,
    pub fallback_card: CardSpec,
    pub plain_fallback: String,
    pub prep_error: Option<ErrorReport>,
}

/// 构造 Release 图像渲染载荷（显式省略 `rows`/`rows_title`/`assets_count`，不展示产物清单）。
pub(crate) fn build_release_image_payload(release: &GithubRelease, repo: &str) -> ReleaseImagePayload {
    let project = repo.rsplit('/').next().unwrap_or(repo);
    let title = release
        .name
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map_or_else(|| format!("{project} {}", release.tag_name), ToOwned::to_owned);
    let owner_fallback = repo
        .split('/')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("github");
    let author = release
        .author
        .as_ref()
        .map(|a| a.login.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(owner_fallback)
        .to_owned();
    let avatar_url = release
        .author
        .as_ref()
        .and_then(|a| a.avatar_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let body = release
        .body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_with_ellipsis(s, IMAGE_BODY_MAX_CHARS));
    let target = release
        .target_commitish
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let timestamp = release.published_at.as_deref().unwrap_or("").trim().to_owned();
    let style = std::env::var("GH_CARD_STYLE")
        .ok()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "auto" | "a" | "b" | "c"))
        .unwrap_or_else(|| "auto".to_owned());

    ReleaseImagePayload {
        kind: "release".to_owned(),
        repo: repo.to_owned(),
        title,
        state_label: if release.prerelease {
            "预发布".to_owned()
        } else {
            "正式发布".to_owned()
        },
        tone: if release.prerelease {
            "warning".to_owned()
        } else {
            "success".to_owned()
        },
        author,
        avatar_url,
        tag_name: release.tag_name.clone(),
        target,
        body,
        timestamp,
        style,
    }
}

/// 生成待投递的发版通知：优先渲染 Release PNG 并签发图床 URL，配上链接 Markdown 按钮；
/// 若本地渲染或图床 URL 不可用，保留 `fallback_card`（同样不含产物清单）和去活化纯文本回退。
pub(crate) async fn prepare_release_notice(
    state: &HostState,
    release: &GithubRelease,
    repo: &str,
    mirror_url: &str,
    asset_missing: bool,
    summary_max_chars: usize,
) -> PreparedReleaseNotice {
    prepare_release_notice_with_renderer(
        state,
        release,
        repo,
        mirror_url,
        asset_missing,
        summary_max_chars,
        None,
    )
    .await
}

pub(crate) async fn prepare_release_notice_with_renderer(
    state: &HostState,
    release: &GithubRelease,
    repo: &str,
    mirror_url: &str,
    asset_missing: bool,
    summary_max_chars: usize,
    renderer_override: Option<Option<&Path>>,
) -> PreparedReleaseNotice {
    let fallback_card = build_release_card(release, repo, mirror_url, summary_max_chars);
    let plain_fallback = build_release_text(release, repo, mirror_url, summary_max_chars, asset_missing);
    let keyboard = fallback_card.build_keyboard();
    let payload = build_release_image_payload(release, repo);

    let mut prep_error = None;
    let image_markdown = match render_release_card_png(&payload, renderer_override).await {
        Ok(Some(png)) => match parse_png_dimensions(&png) {
            Some((width_px, height_px)) => {
                let filename = format!("release_{}.png", sanitize_tag_for_filename(&release.tag_name));
                match state
                    .media
                    .store_bytes("__host__", &png, FileType::Image, Some(&filename), "image/png", None)
                    .await
                {
                    Ok(stored) => match state.media.create_signed_url(&stored.media_id, None).await {
                        Ok(signed) => {
                            let img = CardImage {
                                alt: format!("{} {}", repo.rsplit('/').next().unwrap_or(repo), release.tag_name),
                                url: signed.url,
                                width_px: Some(width_px),
                                height_px: Some(height_px),
                            };
                            Some((MarkdownPayload::native(img.to_qq_markdown()), keyboard))
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "release_push: create_signed_url failed; falling back to Markdown card");
                            prep_error = Some(ErrorReport::local("sign_release_image", err.to_string()));
                            None
                        }
                    },
                    Err(err) => {
                        tracing::warn!(error = %err, "release_push: store_bytes failed; falling back to Markdown card");
                        prep_error = Some(ErrorReport::local("store_release_image", err.to_string()));
                        None
                    }
                }
            }
            None => {
                tracing::warn!("release_push: rendered PNG has invalid IHDR; falling back to Markdown card");
                prep_error = Some(ErrorReport::local("render_release_image", "invalid PNG IHDR"));
                None
            }
        },
        Ok(None) => None,
        Err(err) => {
            tracing::warn!(error = %err, "release_push: image render failed; falling back to Markdown card");
            prep_error = Some(ErrorReport::local("render_release_image", err));
            None
        }
    };

    PreparedReleaseNotice {
        image_markdown,
        fallback_card,
        plain_fallback,
        prep_error,
    }
}

/// 构建 QQ 原生 Markdown 发版卡片降级模板（不含产物清单，保留标题、版本标签、更新说明与链接按钮）。
pub(crate) fn build_release_card(
    release: &GithubRelease,
    repo: &str,
    mirror_url: &str,
    summary_max_chars: usize,
) -> CardSpec {
    let project = repo.rsplit('/').next().unwrap_or(repo);
    let title = release
        .name
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map_or_else(|| format!("{project} {}", release.tag_name), ToOwned::to_owned);

    let mut builder = CardSpec::builder(title)
        .tone(if release.prerelease {
            CardTone::Warning
        } else {
            CardTone::Success
        })
        .eyebrow(format!("{repo} · Release"))
        .badge(if release.prerelease {
            "预发布"
        } else {
            "正式发布"
        })
        .code_field("版本", release.tag_name.clone());

    let md_summary = summarize_markdown_body(
        release.body.as_deref().unwrap_or(""),
        summary_max_chars.clamp(120, 1400),
    );
    if !md_summary.is_empty() {
        builder = builder
            .body_markdown_raw(md_summary)
            .body_max_chars(summary_max_chars.clamp(120, 1400));
    }

    let mut buttons = Vec::new();
    if !release.html_url.trim().is_empty() {
        buttons.push(
            CardButton::link("github", "GitHub 发布页", release.html_url.trim().to_owned())
                .primary(),
        );
    }
    if !mirror_url.trim().is_empty() {
        let btn = CardButton::link("mirror", "Mirror酱加速", mirror_url.trim().to_owned());
        buttons.push(if buttons.is_empty() {
            btn.primary()
        } else {
            btn.secondary()
        });
    }
    if !buttons.is_empty() {
        builder = builder.action_row(buttons);
    }

    builder.build()
}

/// 解析 PNG IHDR 宽高像素（bytes `16..24`）。
pub(crate) fn parse_png_dimensions(png: &[u8]) -> Option<(u32, u32)> {
    if png.len() < 24 || &png[..8] != PNG_MAGIC || &png[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes(png[16..20].try_into().ok()?);
    let h = u32::from_be_bytes(png[20..24].try_into().ok()?);
    (w > 0 && h > 0).then_some((w, h))
}

fn sanitize_tag_for_filename(tag: &str) -> String {
    let cleaned: String = tag
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "latest".to_owned()
    } else {
        cleaned
    }
}

async fn render_release_card_png(
    payload: &ReleaseImagePayload,
    renderer_override: Option<Option<&Path>>,
) -> Result<Option<Vec<u8>>, String> {
    let script = match renderer_override {
        Some(Some(p)) => p.to_path_buf(),
        Some(None) => return Ok(None),
        None => match resolve_renderer_script() {
            Some(p) => p,
            None => return Ok(None),
        },
    };
    let json_bytes = serde_json::to_vec(payload).map_err(|e| format!("serialize payload: {e}"))?;
    let python = resolve_python_bin();

    let mut child = Command::new(&python)
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("spawn {python}: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(&json_bytes)
            .await
            .map_err(|e| format!("write renderer stdin: {e}"))?;
        let _ = stdin.shutdown().await;
    }

    let output = tokio::time::timeout(RENDER_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| format!("gh_card_renderer timed out after {RENDER_TIMEOUT:?}"))?
        .map_err(|e| format!("gh_card_renderer wait failed: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "gh_card_renderer exited {:?}: {}",
            output.status.code(),
            stderr.trim()
        ));
    }
    if output.stdout.len() < PNG_MAGIC.len() || &output.stdout[..PNG_MAGIC.len()] != PNG_MAGIC {
        return Err("gh_card_renderer did not return valid PNG bytes".to_owned());
    }
    Ok(Some(output.stdout))
}

fn resolve_renderer_script() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("GH_CARD_RENDERER") {
        let trimmed = env_path.trim();
        if trimmed.eq_ignore_ascii_case("off") || trimmed.eq_ignore_ascii_case("disabled") {
            return None;
        }
        let p = PathBuf::from(trimmed);
        if p.is_file() {
            return Some(p);
        }
    }
    let mut candidates = vec![
        PathBuf::from("/app/plugins/github/gh_card_renderer.py"),
        PathBuf::from("plugins/github/gh_card_renderer.py"),
    ];
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.insert(0, dir.join("gh_card_renderer.py"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn resolve_python_bin() -> String {
    for candidate in ["/usr/local/bin/python3", "/opt/venv/bin/python3"] {
        if PathBuf::from(candidate).is_file() {
            return candidate.to_owned();
        }
    }
    if cfg!(windows) {
        "python".to_owned()
    } else {
        "python3".to_owned()
    }
}

/// 保留干净的 Markdown 排版（标题、列表、粗体、行内代码、引用），只剥离 HTML 与图片及第三方内联链接目标。
pub(crate) fn summarize_markdown_body(body: &str, max_chars: usize) -> String {
    let no_html = strip_html_tags(body);
    let mut lines: Vec<String> = Vec::new();
    let mut in_fence = false;
    for raw in no_html.lines() {
        let line = raw.trim();
        if line.starts_with("```") || line.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let cleaned = strip_links_and_images(line);
        let trimmed = cleaned.trim();
        if trimmed.is_empty()
            || trimmed
                .chars()
                .all(|c| matches!(c, '-' | '*' | '_' | '='))
        {
            if lines.last().is_some_and(|l| !l.is_empty()) {
                lines.push(String::new());
            }
            continue;
        }
        // 把多级 `#` 标题统一规范为 QQ 兼容更好的加粗小节头，保留 `- ` 列表、`**粗体**`、`` `代码` `` 与 `> 引用`。
        let normalized = if trimmed.starts_with('#') {
            let heading = trimmed.trim_start_matches('#').trim();
            if heading.is_empty() {
                String::new()
            } else {
                format!("**{}**", heading.trim_matches('*').trim())
            }
        } else {
            trimmed.to_owned()
        };
        if !normalized.is_empty() {
            lines.push(normalized);
        }
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    // 截断并打断可能残余的未闭合 `<`、`](`、`![`，确保 `body_markdown_raw` 对外部 Release 说明安全无注入。
    truncate_with_ellipsis(&lines.join("\n"), max_chars)
        .replace('<', "<\u{200B}")
        .replace("](", "]\u{200B}(")
        .replace("![", "!\u{200B}[")
}

/// 仅去掉图片 `![a](u)` 并把 `[text](url)` 还原为 `text`，保留其它 Markdown 语法。
fn strip_links_and_images(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let is_image = chars[i] == '!' && chars.get(i + 1) == Some(&'[');
        if chars[i] == '[' || is_image {
            let start = if is_image { i + 1 } else { i };
            if let Some((text, next)) = parse_link(&chars, start) {
                if !is_image {
                    out.push_str(&text);
                }
                i = next;
                continue;
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

/// 构造发版文字：版本号、标题、摘要、GitHub 与 Mirror酱 链接。
pub(crate) fn build_release_text(
    release: &GithubRelease,
    repo: &str,
    mirror_url: &str,
    summary_max_chars: usize,
    asset_missing: bool,
) -> String {
    let project = repo.rsplit('/').next().unwrap_or(repo);
    let mut out = format!("📦 {project} {} 已发布", release.tag_name);
    if let Some(title) = release
        .name
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty() && *t != release.tag_name)
    {
        out.push_str(&format!("\n标题：{title}"));
    }
    let summary = summarize_body(release.body.as_deref().unwrap_or(""), summary_max_chars);
    if !summary.is_empty() {
        out.push_str(&format!("\n\n更新摘要：\n{summary}"));
    }
    out.push_str("\n\n下载：");
    if !release.html_url.is_empty() {
        out.push_str(&format!("\nGitHub：{}", release.html_url));
    }
    if !mirror_url.trim().is_empty() {
        out.push_str(&format!("\nMirror酱：{}", mirror_url.trim()));
    }
    if asset_missing {
        out.push_str("\n（本次未找到安装包文件，请通过上方链接下载）");
    }
    out
}

/// 去掉 Markdown 标记 / 图片 / HTML 后按字符数截断（QQ 纯文本不渲染 Markdown）。
pub(crate) fn summarize_body(body: &str, max_chars: usize) -> String {
    let no_html = strip_html_tags(body);
    let mut lines: Vec<String> = Vec::new();
    let mut in_fence = false;
    for raw in no_html.lines() {
        let line = raw.trim();
        if line.starts_with("```") || line.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let line = strip_markdown_line(line);
        if line.is_empty() {
            if lines.last().is_some_and(|l| !l.is_empty()) {
                lines.push(String::new());
            }
            continue;
        }
        lines.push(line);
    }
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
    truncate_with_ellipsis(&lines.join("\n"), max_chars)
}

fn strip_html_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    for c in s.chars() {
        match c {
            '<' => depth += 1,
            '>' if depth > 0 => depth -= 1,
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

fn strip_markdown_line(line: &str) -> String {
    let mut l = line.trim_start_matches('#').trim_start();
    while let Some(rest) = l.strip_prefix('>') {
        l = rest.trim_start();
    }
    let bullet = ["- ", "* ", "+ "].iter().find_map(|p| l.strip_prefix(p));
    let body = strip_inline_markdown(bullet.unwrap_or(l));
    let body = body.trim();
    // 分隔线（`---` / `***`）去掉后为空，直接丢弃。
    if body.chars().all(|c| matches!(c, '-' | '*' | '_' | '=')) {
        return String::new();
    }
    match bullet {
        Some(_) => format!("• {body}"),
        None => body.to_owned(),
    }
}

/// 处理图片 `![a](u)`（删除）、链接 `[t](u)`（保留文字）与强调/行内代码符号。
fn strip_inline_markdown(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let is_image = chars[i] == '!' && chars.get(i + 1) == Some(&'[');
        if chars[i] == '[' || is_image {
            let start = if is_image { i + 1 } else { i };
            if let Some((text, next)) = parse_link(&chars, start) {
                if !is_image {
                    out.push_str(&text);
                }
                i = next;
                continue;
            }
        }
        let is_markup = matches!(chars[i], '*' | '`' | '~')
            || (chars[i] == '_' && is_emphasis_underscore(&chars, i));
        if !is_markup {
            out.push(chars[i]);
        }
        i += 1;
    }
    out
}

/// 解析 `[text](url)`，返回 (text, 结束后下标)。
fn parse_link(chars: &[char], open: usize) -> Option<(String, usize)> {
    let close = (open + 1..chars.len()).find(|&j| chars[j] == ']')?;
    if chars.get(close + 1) != Some(&'(') {
        return None;
    }
    let end = (close + 2..chars.len()).find(|&j| chars[j] == ')')?;
    Some((chars[open + 1..close].iter().collect(), end + 1))
}

/// 只把 `__x__` 这类强调下划线去掉，保留 `arm64_v8a` 这种词内下划线。
fn is_emphasis_underscore(chars: &[char], i: usize) -> bool {
    let prev_alnum = i > 0 && chars[i - 1].is_alphanumeric();
    let next_alnum = chars.get(i + 1).is_some_and(|c| c.is_alphanumeric());
    !(prev_alnum && next_alnum)
}

fn truncate_with_ellipsis(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// 链接去活化：URL 主机名中的 `.` 换成 `[.]`，让 QQ 不再识别为可点击外链。
pub(crate) fn defang_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;
    while let Some(pos) = find_scheme(rest) {
        let (before, from_scheme) = rest.split_at(pos);
        out.push_str(before);
        let scheme_len = from_scheme.find("://").map_or(0, |p| p + 3);
        out.push_str(&from_scheme[..scheme_len]);
        let after = &from_scheme[scheme_len..];
        let host_end = after
            .find(|c: char| matches!(c, '/' | '?' | '#') || c.is_whitespace())
            .unwrap_or(after.len());
        out.push_str(&after[..host_end].replace('.', "[.]"));
        rest = &after[host_end..];
    }
    out.push_str(rest);
    out
}

fn find_scheme(s: &str) -> Option<usize> {
    match (s.find("https://"), s.find("http://")) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// 发送发布说明：优先发「PNG 图片卡片 + Markdown 链接按钮」；若本地不可渲染或明确被 QQ 拒收，
/// 依次回退为原生 Markdown 文字卡片与去活化纯文本；超时/断连/5xx 等送达不确定情况绝不重试。
pub(crate) async fn send_release_text(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
    notice: &PreparedReleaseNotice,
) -> TextOutcome {
    let mut errors = notice.prep_error.iter().cloned().collect::<Vec<_>>();
    if let Some((markdown, keyboard)) = &notice.image_markdown {
        match send_raw_markdown(state, bot_id, group_openid, markdown, keyboard).await {
            Ok(id) => {
                return TextOutcome {
                    sent: true,
                    uncertain: false,
                    msg_id: id,
                    defanged: false,
                    errors,
                };
            }
            Err((err, uncertain)) => {
                errors.push(err);
                if uncertain {
                    tracing::warn!(
                        bot_id,
                        group_openid,
                        errors = ?errors,
                        "release_push: image markdown send uncertain; skipping fallback"
                    );
                    return TextOutcome {
                        sent: false,
                        uncertain: true,
                        msg_id: None,
                        defanged: false,
                        errors,
                    };
                }
            }
        }
    }

    match send_card_auto(state, bot_id, group_openid, &notice.fallback_card).await {
        Ok(id) => {
            return TextOutcome {
                sent: true,
                uncertain: false,
                msg_id: id,
                defanged: false,
                errors,
            };
        }
        Err((err, uncertain)) => {
            errors.push(err);
            if uncertain {
                tracing::warn!(
                    bot_id,
                    group_openid,
                    errors = ?errors,
                    "release_push: card send uncertain; skipping defang retry"
                );
                return TextOutcome {
                    sent: false,
                    uncertain: true,
                    msg_id: None,
                    defanged: false,
                    errors,
                };
            }
        }
    }
    let defanged = defang_urls(&notice.plain_fallback);
    if defanged == notice.plain_fallback {
        tracing::warn!(
            bot_id,
            group_openid,
            errors = ?errors,
            "release_push: release card rejected and no URLs to defang"
        );
        return TextOutcome {
            sent: false,
            uncertain: false,
            msg_id: None,
            defanged: false,
            errors,
        };
    }
    match send_plain(state, bot_id, group_openid, &defanged).await {
        Ok(id) => TextOutcome {
            sent: true,
            uncertain: false,
            msg_id: id,
            defanged: true,
            errors,
        },
        Err((err, uncertain)) => {
            errors.push(err);
            tracing::warn!(
                bot_id,
                group_openid,
                uncertain,
                errors = ?errors,
                "release_push: release notice failed (image markdown, fallback card, and defanged text)"
            );
            TextOutcome {
                sent: false,
                uncertain,
                msg_id: None,
                defanged: true,
                errors,
            }
        }
    }
}

async fn send_raw_markdown(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
    markdown: &MarkdownPayload,
    keyboard: &Option<KeyboardPayload>,
) -> Result<Option<String>, (ErrorReport, bool)> {
    let params = QqSendParams {
        bot_id: bot_id.to_owned(),
        target: MessageTarget::Group {
            group_openid: group_openid.to_owned(),
        },
        body: MessageBody::RawMarkdown {
            markdown: markdown.clone(),
            keyboard: keyboard.clone(),
        },
        render_mode: RenderMode::NativeMarkdown,
        reply_to_msg_id: None,
        reply_to_event_id: None,
        proactive: true,
        enqueue_on_quota_exceeded: false,
        idempotency_key: None,
    };
    send_via_pipeline(state, &params, "send_release_image_card").await
}

async fn send_card_auto(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
    card: &CardSpec,
) -> Result<Option<String>, (ErrorReport, bool)> {
    let params = QqSendParams {
        bot_id: bot_id.to_owned(),
        target: MessageTarget::Group {
            group_openid: group_openid.to_owned(),
        },
        body: MessageBody::Card(card.clone()),
        render_mode: RenderMode::Auto,
        reply_to_msg_id: None,
        reply_to_event_id: None,
        proactive: true,
        enqueue_on_quota_exceeded: false,
        idempotency_key: None,
    };
    send_via_pipeline(state, &params, "send_release_card").await
}

/// 走统一发信管线：可借道 270s 内的被动锚点，不行再扣主动配额；同步返回送达不确定标记。
async fn send_plain(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
    text: &str,
) -> Result<Option<String>, (ErrorReport, bool)> {
    let params = QqSendParams {
        bot_id: bot_id.to_owned(),
        target: MessageTarget::Group {
            group_openid: group_openid.to_owned(),
        },
        body: MessageBody::Text(text.to_owned()),
        render_mode: RenderMode::PlainText,
        reply_to_msg_id: None,
        reply_to_event_id: None,
        proactive: true,
        enqueue_on_quota_exceeded: false,
        idempotency_key: None,
    };
    send_via_pipeline(state, &params, "send_text").await
}

async fn send_via_pipeline(
    state: &HostState,
    params: &QqSendParams,
    stage: &'static str,
) -> Result<Option<String>, (ErrorReport, bool)> {
    match state.sender.send("__host__", params).await {
        Ok(res) => Ok(res.message_id),
        Err(err) => {
            let uncertain = bot_core::is_delivery_uncertain(&err);
            let rep = match err {
                bot_core::CoreError::QqApi(api) => ErrorReport::from_qq(stage, &api),
                other => ErrorReport::local(stage, other.to_string()),
            };
            Err((rep, uncertain))
        }
    }
}

/// 发送 `msg_type = 7` 文件消息（主动消息，不带 `msg_id`），并按主动配额记账。
///
/// 仅当确认上游明确拒收（如 4xx / 建连失败）时退回本地配额；超时/断连/5xx 保留配额消耗，避免超发。
pub(crate) async fn send_file_message(
    state: &HostState,
    bot_id: &str,
    group_openid: &str,
    file_info: &str,
) -> Result<Option<String>, (ErrorReport, bool)> {
    let client = state
        .sender
        .client(bot_id)
        .map_err(|e| (ErrorReport::local("send_file", e.to_string()), false))?;
    let target = MessageTarget::Group {
        group_openid: group_openid.to_owned(),
    };
    let now = Utc::now();
    let target_key = target.target_key();
    let period_key = proactive_period_key(&target, now);
    let limit = state.config.quota.effective_limit(bot_id, &target);
    let outcome = state
        .store
        .try_consume_quota(bot_id, &target_key, &period_key, limit, now.timestamp())
        .await
        .map_err(|e| (ErrorReport::local("send_file", e.to_string()), false))?;
    if matches!(outcome, bot_core::QuotaConsumeOutcome::Exceeded { .. }) {
        return Err((
            ErrorReport::local(
                "send_file",
                format!("local proactive quota exceeded ({period_key}, limit={limit})"),
            ),
            false,
        ));
    }
    let mut req = SendMessageRequest::text("");
    req.content = None;
    req.msg_type = MsgType::Media;
    req.media = Some(MediaRef {
        file_info: file_info.to_owned(),
    });
    match client.send_group_message(group_openid, &req).await {
        Ok(resp) => Ok((!resp.id.is_empty()).then_some(resp.id)),
        Err(err) => {
            let uncertain = bot_core::is_qq_api_uncertain(&err);
            if !uncertain {
                let _ = state
                    .store
                    .refund_quota(bot_id, &target_key, &period_key, now.timestamp())
                    .await;
            }
            Err((ErrorReport::from_qq("send_file", &err), uncertain))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(body: &str, name: Option<&str>) -> GithubRelease {
        GithubRelease {
            id: 1,
            tag_name: "v0.3.2".to_owned(),
            name: name.map(ToOwned::to_owned),
            body: Some(body.to_owned()),
            html_url: "https://github.com/example-org/example-app/releases/tag/v0.3.2".to_owned(),
            draft: false,
            prerelease: false,
            published_at: Some("2026-12-09T00:00:00Z".to_owned()),
            target_commitish: Some("main".to_owned()),
            author: None,
            assets: Vec::new(),
        }
    }

    #[test]
    fn release_card_and_image_payload_omit_asset_inventory() {
        let r = release(
            "## 新增功能\n- **重要**：支持 `arm64_v8a`\n![img](https://x/y.png)",
            Some("ExampleApp v0.3.2"),
        );
        let card = build_release_card(
            &r,
            "example-org/example-app",
            "https://mirrorchyan.com/zh/projects?rid=ExampleApp",
            300,
        );
        let plain = build_release_text(
            &r,
            "example-org/example-app",
            "https://mirrorchyan.com/zh/projects?rid=ExampleApp",
            300,
            false,
        );
        assert!(card.validate_enterprise().unwrap().is_empty());
        let (md, kb) = card.render_native_markdown();
        let body = md.content.as_deref().unwrap_or("");
        assert!(body.contains("ExampleApp v0.3.2"));
        assert!(body.contains("- **重要**：支持 `arm64_v8a`"));
        assert!(!body.contains("![img]"));
        assert!(!body.contains("安装包"));
        assert!(kb.is_some());
        assert!(plain.contains("Mirror酱"));

        let img_json = serde_json::to_value(build_release_image_payload(&r, "example-org/example-app"))
            .unwrap();
        assert_eq!(img_json["kind"], "release");
        assert_eq!(img_json["author"], "example-org");
        assert!(img_json.get("rows").is_none());
        assert!(img_json.get("assets_count").is_none());
    }

    #[test]
    fn parse_png_dimensions_reads_ihdr() {
        let mut png = Vec::new();
        png.extend_from_slice(PNG_MAGIC);
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&1440u32.to_be_bytes());
        png.extend_from_slice(&920u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]);
        assert_eq!(parse_png_dimensions(&png), Some((1440, 920)));
        assert_eq!(parse_png_dimensions(b"not-a-png"), None);
    }

    #[test]
    fn summary_strips_markdown_images_and_html() {
        let body = "## What's Changed\n\n![shot](https://x/y.png)\n- **修复** 闪退 by @a in [#12](https://github.com/x/pull/12)\n* 新增 `arm64_v8a` 构建\n<details><summary>more</summary>\n\n```\ncode\n```\n\n---\n> 注意 __备份__";
        let s = summarize_body(body, 500);
        assert_eq!(
            s,
            "What's Changed\n\n• 修复 闪退 by @a in #12\n• 新增 arm64_v8a 构建\nmore\n\n注意 备份"
        );
        let long = summarize_body(&"字".repeat(600), 500);
        assert_eq!(long.chars().count(), 500);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn release_text_contains_links_and_title() {
        let t = build_release_text(
            &release("- a", Some("ExampleApp 0.3.2")),
            "example-org/example-app",
            "https://mirrorchyan.com/zh/projects?rid=ExampleApp",
            500,
            false,
        );
        assert!(t.starts_with("📦 example-app v0.3.2 已发布\n标题：ExampleApp 0.3.2"));
        assert!(t.contains("GitHub：https://github.com/example-org/example-app/releases/tag/v0.3.2"));
        assert!(t.contains("Mirror酱：https://mirrorchyan.com/zh/projects?rid=ExampleApp"));
        let same_title = build_release_text(&release("", Some("v0.3.2")), "a/b", "", 10, true);
        assert!(!same_title.contains("标题"));
        assert!(same_title.contains("未找到安装包"));
    }

    #[test]
    fn defang_only_touches_url_hosts() {
        let s = "见 https://github.com/a/b.c?x=1.2 与 http://mirrorchyan.com 版本 0.3.2";
        assert_eq!(
            defang_urls(s),
            "见 https://github[.]com/a/b.c?x=1.2 与 http://mirrorchyan[.]com 版本 0.3.2"
        );
        assert_eq!(defang_urls("无链接 v1.2"), "无链接 v1.2");
    }
}
