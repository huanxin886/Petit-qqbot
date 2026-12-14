//! 大厂克制精密风 GitHub QQ 卡片工厂（Linear / GitHub / Vercel 风格）。
//!
//! 所有卡片均通过 [`CardSpec`] + [`CardBuilder`] 构造，并严格满足 `docs/design-system.md`：
//! - 单卡 `Primary` (`style = 4`) 按钮 ≤ 1 个
//! - 每行按钮 1~3 个，按钮文案 ≤ 16 字符
//! - 元数据 `fields` ≤ 8 项
//! - 高危操作（`Merge` / `Close`）使用 `Danger` (`style = 3`) 且经二次确认卡 + `SpecifyUsers` 锁定

mod verify;

pub use verify::{
    build_verify_record_card, build_verify_repos_card, build_verify_start_card,
    build_verify_unchecked_card,
};

use bot_rpc_schema::GithubBindingStatusResult;
use qq_official_types::{ButtonPermission, CardButton, CardSpec, CardTone, truncate_chars};
use serde::Serialize;

use crate::store::{PendingDigest, Subscription};

/// Eyebrow 标准格式：`GitHub · owner/repo` 或 `GitHub · owner/repo · #r{id}`。
#[must_use]
pub fn format_eyebrow(repo: &str, short_id: Option<i64>) -> String {
    match short_id {
        Some(id) => format!("GitHub · {repo} · #r{id}"),
        None => format!("GitHub · {repo}"),
    }
}

/// Pull Request 卡片展示数据。
#[derive(Debug, Clone)]
pub struct PrCardData {
    pub repo: String,
    pub number: u64,
    pub short_id: i64,
    pub title: String,
    pub state_label: String,
    pub tone: CardTone,
    pub is_open: bool,
    pub author: String,
    pub head_ref: String,
    pub base_ref: String,
    pub additions: Option<u64>,
    pub deletions: Option<u64>,
    pub changed_files: Option<u64>,
    pub summary: Option<String>,
    pub body: Option<String>,
    pub html_url: String,
    pub timestamp: String,
}

/// 构建 Pull Request 通知/详情卡片。
#[must_use]
pub fn build_pr_card(d: &PrCardData) -> CardSpec {
    let mut b = CardSpec::builder(format!("#{} {}", d.number, truncate_chars(&d.title, 96)))
        .tone(d.tone)
        .eyebrow(format_eyebrow(&d.repo, Some(d.short_id)))
        .badge(d.state_label.clone())
        .field("作者", format!("@{}", d.author));

    if !d.head_ref.is_empty() && !d.base_ref.is_empty() {
        b = b.code_field("分支", format!("{} → {}", d.head_ref, d.base_ref));
    }
    if let (Some(add), Some(del)) = (d.additions, d.deletions) {
        let diff = match d.changed_files {
            Some(files) => format!("+{add} / -{del}（{files} 个文件）"),
            None => format!("+{add} / -{del}"),
        };
        b = b.code_field("变更", diff);
    }
    if let Some(summary) = &d.summary {
        if !summary.trim().is_empty() {
            b = b.summary_quote(summary.clone());
        }
    }
    if let Some(body) = &d.body {
        if !body.trim().is_empty() {
            b = b.body(body.clone()).body_max_chars(420);
        }
    }

    let tag = format!("#r{}", d.short_id);
    if d.is_open {
        let mut row1 = vec![
            CardButton::callback("approve", "批准", format!("gh:approve:{tag}"))
                .primary()
                .plain_hint(format!("/gh approve {tag}")),
            CardButton::command("reply", "回复", format!("/gh r {tag} "))
                .outline()
                .plain_hint(format!("/gh r {tag} <内容>")),
        ];
        if !d.html_url.is_empty() {
            row1.push(CardButton::link("open", "查看", d.html_url.clone()).secondary());
        }
        b = b.action_row(row1).action_row(vec![
            CardButton::callback("merge", "合并", format!("gh:merge:{tag}"))
                .danger()
                .plain_hint(format!("/gh merge {tag}")),
            CardButton::callback("close", "关闭", format!("gh:close:{tag}"))
                .danger()
                .plain_hint(format!("/gh close {tag}")),
        ]);
    } else if !d.html_url.is_empty() {
        b = b.action_row(vec![
            CardButton::link("open", "查看", d.html_url.clone()).secondary(),
        ]);
    }

    b.footnote(format!("{} · {tag} · 回复 /gh r {tag} <内容>", d.timestamp))
        .build()
}

/// Issue 卡片展示数据。
#[derive(Debug, Clone)]
pub struct IssueCardData {
    pub repo: String,
    pub number: u64,
    pub short_id: i64,
    pub title: String,
    pub state_label: String,
    pub tone: CardTone,
    pub is_open: bool,
    pub author: String,
    pub labels: Vec<String>,
    pub body: Option<String>,
    pub html_url: String,
    pub timestamp: String,
}

/// 构建 Issue 通知/详情卡片。
#[must_use]
pub fn build_issue_card(d: &IssueCardData) -> CardSpec {
    let mut b = CardSpec::builder(format!("#{} {}", d.number, truncate_chars(&d.title, 96)))
        .tone(d.tone)
        .eyebrow(format_eyebrow(&d.repo, Some(d.short_id)))
        .badge(d.state_label.clone())
        .field("作者", format!("@{}", d.author));

    if !d.labels.is_empty() {
        b = b.code_field("标签", d.labels.join(", "));
    }
    if let Some(body) = &d.body {
        if !body.trim().is_empty() {
            b = b.body(body.clone()).body_max_chars(420);
        }
    }

    let tag = format!("#r{}", d.short_id);
    if d.is_open {
        let mut row = vec![
            CardButton::command("reply", "回复", format!("/gh r {tag} "))
                .outline()
                .plain_hint(format!("/gh r {tag} <内容>")),
            CardButton::callback("close", "关闭", format!("gh:close:{tag}"))
                .danger()
                .plain_hint(format!("/gh close {tag}")),
        ];
        if !d.html_url.is_empty() {
            row.push(CardButton::link("open", "查看", d.html_url.clone()).secondary());
        }
        b = b.action_row(row);
    } else if !d.html_url.is_empty() {
        b = b.action_row(vec![
            CardButton::link("open", "查看", d.html_url.clone()).secondary(),
        ]);
    }

    b.footnote(format!("{} · {tag}", d.timestamp)).build()
}

/// 评论 / Review 卡片展示数据。
#[derive(Debug, Clone)]
pub struct CommentCardData {
    pub repo: String,
    pub number: u64,
    pub short_id: i64,
    pub title: String,
    pub badge: String,
    pub tone: CardTone,
    pub author: String,
    pub file_path: Option<String>,
    pub body: String,
    pub html_url: String,
    pub timestamp: String,
}

/// 构建 Issue/PR 评论与 Review 通知卡片（含一键触发会话锁的「快速回复」按钮）。
#[must_use]
pub fn build_comment_card(d: &CommentCardData) -> CardSpec {
    let tag = format!("#r{}", d.short_id);
    let mut b = CardSpec::builder(format!("#{} {}", d.number, truncate_chars(&d.title, 88)))
        .tone(d.tone)
        .eyebrow(format_eyebrow(&d.repo, Some(d.short_id)))
        .badge(d.badge.clone())
        .summary_quote(format!("@{} 发表了{}", d.author, d.badge))
        .field("作者", format!("@{}", d.author));

    if let Some(path) = &d.file_path {
        if !path.is_empty() {
            b = b.code_field("文件", path.clone());
        }
    }
    if !d.body.trim().is_empty() {
        b = b.body(d.body.clone()).body_max_chars(460);
    }

    let mut row = vec![
        CardButton::callback("quick_reply", "快速回复", format!("gh:reply:{tag}"))
            .outline()
            .plain_hint(format!("/gh r {tag} <内容>")),
    ];
    if !d.html_url.is_empty() {
        row.push(CardButton::link("open", "打开原帖", d.html_url.clone()).secondary());
    }

    b.action_row(row)
        .footnote(format!("{} · {tag}", d.timestamp))
        .build()
}

/// Push 中的单条提交摘要。
#[derive(Debug, Clone, Default)]
pub struct PushCommit {
    pub sha: String,
    pub message: String,
    pub author: String,
}

/// Push 通知卡片数据。
#[derive(Debug, Clone)]
pub struct PushCardData {
    pub repo: String,
    pub branch: String,
    pub pusher: String,
    pub commit_count: usize,
    pub head_sha_short: String,
    pub commits_preview: Vec<String>,
    pub commits: Vec<PushCommit>,
    pub forced: bool,
    pub compare_url: String,
    pub timestamp: String,
    /// 推送前完整 SHA（compare 的 base）；分支新建时是全零 SHA。
    pub before_sha: String,
    /// 推送后完整 SHA（compare 的 head）。
    pub after_sha: String,
    /// 新增/删除行数：Webhook 载荷不带，交付前由 compare 接口补齐。
    pub additions: Option<u64>,
    pub deletions: Option<u64>,
    /// 变更文件数：compare 优先，回退为载荷里 `added/removed/modified` 的并集。
    pub changed_files: Option<u64>,
    /// compare 触及 GitHub 300 文件上限时为 true（文件数是下界）。
    pub files_truncated: bool,
}

impl PushCardData {
    /// 是否已拿到行级增删（compare 补齐后才为 true）。
    #[must_use]
    pub fn has_line_stats(&self) -> bool {
        self.additions.is_some() && self.deletions.is_some()
    }

    /// GitHub 风格的变更摘要：`+N / -M · 3 个文件`；只有文件数时退化为 `3 个文件`。
    #[must_use]
    pub fn change_summary(&self) -> Option<String> {
        let files = self
            .changed_files
            .map(|n| format!("{n}{} 个文件", if self.files_truncated { "+" } else { "" }));
        match (self.additions, self.deletions, files) {
            (Some(add), Some(del), Some(files)) => Some(format!("+{add} / -{del} · {files}")),
            (Some(add), Some(del), None) => Some(format!("+{add} / -{del}")),
            (_, _, Some(files)) => Some(files),
            _ => None,
        }
    }
}

/// 构建 Push 通知卡片。
#[must_use]
pub fn build_push_card(d: &PushCardData) -> CardSpec {
    let mut b = CardSpec::builder(format!("向 {} 推送了 {} 个提交", d.branch, d.commit_count))
        .tone(CardTone::Info)
        .eyebrow(format_eyebrow(&d.repo, None))
        .badge("推送")
        .code_field("分支", d.branch.clone())
        .code_field("提交", d.head_sha_short.clone())
        .field("推送者", format!("@{}", d.pusher));

    if let Some(change) = d.change_summary() {
        b = b.field("变更", change);
    }
    if !d.commits_preview.is_empty() {
        b = b.body(d.commits_preview.join("\n")).body_max_chars(480);
    }
    if !d.compare_url.is_empty() {
        b = b.action_row(vec![
            CardButton::link("compare", "查看对比", d.compare_url.clone()).secondary(),
        ]);
    }
    b.footnote(d.timestamp.clone()).build()
}

/// CI Workflow Run 卡片数据。
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct WorkflowCardData {
    pub repo: String,
    pub workflow_name: String,
    pub branch: String,
    /// 完整提交 SHA（同提交多工作流合并推送的分组键）；缺失时为空串。
    pub head_sha: String,
    pub head_sha_short: String,
    /// GitHub `workflow_run.id`，与 `run_attempt` 组成重投去重键。
    pub run_id: Option<u64>,
    pub run_attempt: Option<u64>,
    pub conclusion: String,
    pub passed: bool,
    pub actor: String,
    pub html_url: String,
    pub timestamp: String,
    pub run_number: Option<u64>,
    pub event: String,
    pub duration_secs: Option<i64>,
    pub commit_message: String,
}

/// 构建 GitHub Actions `workflow_run` 完成卡片。
#[must_use]
pub fn build_workflow_card(d: &WorkflowCardData) -> CardSpec {
    let (tone, badge) = if d.passed {
        (CardTone::Success, "通过")
    } else {
        (CardTone::Danger, "失败")
    };
    let mut b = CardSpec::builder(truncate_chars(&d.workflow_name, 88))
        .tone(tone)
        .eyebrow(format_eyebrow(&d.repo, None))
        .badge(badge)
        .summary_quote(format!("工作流结束：{}", d.conclusion))
        .code_field("分支", d.branch.clone())
        .code_field("提交", d.head_sha_short.clone())
        .field("触发者", format!("@{}", d.actor));

    if !d.html_url.is_empty() {
        b = b.action_row(vec![
            CardButton::link("logs", "查看运行", d.html_url.clone()).secondary(),
        ]);
    }
    b.footnote(d.timestamp.clone()).build()
}

/// 构建同一提交多个 `workflow_run` 的汇总卡片（调用方保证 `runs` 至少 2 条且同仓同 SHA）。
///
/// 任一工作流未成功即整卡标失败色，避免「多数成功」掩盖失败。
#[must_use]
pub fn build_workflow_batch_card(runs: &[WorkflowCardData]) -> CardSpec {
    let Some(first) = runs.first() else {
        return build_notice_card(
            CardTone::Neutral,
            "工作流",
            "工作流汇总",
            "无运行记录",
            None,
        );
    };
    let mut ordered: Vec<&WorkflowCardData> = runs.iter().collect();
    ordered.sort_by_key(|r| workflow_sort_rank(r));
    let failed = ordered.iter().filter(|r| !r.passed).count();
    let (tone, badge) = if failed == 0 {
        (CardTone::Success, "全部通过".to_owned())
    } else {
        (CardTone::Danger, format!("{failed} 个失败"))
    };
    let commit = ordered
        .iter()
        .map(|r| r.commit_message.trim())
        .find(|m| !m.is_empty())
        .unwrap_or("");
    let lines: Vec<String> = ordered.iter().map(|r| workflow_run_line(r)).collect();
    let mut b = CardSpec::builder(format!("工作流汇总 · {} 个", runs.len()))
        .tone(tone)
        .eyebrow(format_eyebrow(&first.repo, None))
        .badge(badge)
        .code_field("分支", first.branch.clone())
        .code_field("提交", first.head_sha_short.clone())
        .field("触发者", format!("@{}", first.actor));
    if !commit.is_empty() {
        b = b.summary_quote(truncate_chars(commit, 120));
    }
    b = b.body(lines.join("\n")).body_max_chars(600);
    // 优先跳到失败的那次运行，排查最常用；全部成功时跳第一条。
    let link = runs
        .iter()
        .find(|r| !r.passed && !r.html_url.is_empty())
        .or_else(|| runs.iter().find(|r| !r.html_url.is_empty()));
    if let Some(r) = link {
        b = b.action_row(vec![
            CardButton::link("logs", "查看运行", r.html_url.clone()).secondary(),
        ]);
    }
    let ts = runs.last().map_or(&first.timestamp, |r| &r.timestamp);
    b.footnote(ts.clone()).build()
}

/// 失败优先、其次取消/超时、成功放最后，避免截断时隐藏异常工作流。
#[must_use]
pub fn workflow_sort_rank(r: &WorkflowCardData) -> u8 {
    if !r.passed && !r.conclusion.eq_ignore_ascii_case("cancelled") {
        0
    } else if !r.passed {
        1
    } else {
        2
    }
}

/// 汇总卡单行：名称 · 结论 · 触发事件 · 耗时 · 运行编号（缺失项省略）。
fn workflow_run_line(r: &WorkflowCardData) -> String {
    let mut parts = vec![
        truncate_chars(&r.workflow_name, 48),
        conclusion_zh(&r.conclusion).to_owned(),
    ];
    if !r.event.is_empty() {
        parts.push(r.event.clone());
    }
    if let Some(secs) = r.duration_secs {
        parts.push(format_duration(secs));
    }
    if let Some(n) = r.run_number {
        parts.push(format!("#{n}"));
    }
    parts.join(" · ")
}

/// GitHub `conclusion` 中文名。
#[must_use]
pub fn conclusion_zh(c: &str) -> &str {
    match c {
        "success" => "成功",
        "failure" => "失败",
        "cancelled" => "已取消",
        "timed_out" => "超时",
        "action_required" => "待处理",
        other => other,
    }
}

/// 秒数转「X时Y分 / X分Y秒 / X秒」。
#[must_use]
pub fn format_duration(secs: i64) -> String {
    let s = secs.max(0);
    if s >= 3600 {
        format!("{}时{}分", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}分{}秒", s / 60, s % 60)
    } else {
        format!("{s}秒")
    }
}

/// Release 附件。
#[derive(Debug, Clone, Default)]
pub struct ReleaseAsset {
    pub name: String,
    pub size: u64,
    pub download_count: u64,
}

/// Release（正式版 / 预发布）卡片数据。
#[derive(Debug, Clone)]
pub struct ReleaseCardData {
    pub repo: String,
    pub tag_name: String,
    pub name: String,
    pub prerelease: bool,
    pub author: String,
    pub target: String,
    pub assets_count: usize,
    pub assets: Vec<ReleaseAsset>,
    pub body: Option<String>,
    pub html_url: String,
    pub timestamp: String,
}

/// 分类发版说明的类别（固定顺序：新功能 / Bug 修复 / 优化调整 / 移除与变更）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseCategory {
    Feat,
    Fix,
    Opt,
    Breaking,
}

impl ReleaseCategory {
    /// 展示用中文标题。
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Feat => "新功能",
            Self::Fix => "Bug 修复",
            Self::Opt => "优化调整",
            Self::Breaking => "移除与变更",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Feat => 0,
            Self::Fix => 1,
            Self::Opt => 2,
            Self::Breaking => 3,
        }
    }

    const ALL: [Self; 4] = [Self::Feat, Self::Fix, Self::Opt, Self::Breaking];
}

/// 单个分类发版说明分组。
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReleaseSection {
    pub kind: ReleaseCategory,
    pub label: String,
    pub items: Vec<String>,
}

/// 从 Release 正文中解析出的结构化更新说明（仅当存在可识别分类小节时返回 `Some`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedReleaseNotes {
    pub sections: Vec<ReleaseSection>,
    /// 正文中统计的被折叠杂项/细节改动数量（如 `> 另有 N 项杂项/细节改动`）。
    pub misc_count: usize,
}

impl ParsedReleaseNotes {
    /// 全部有效分类条目总数。
    #[must_use]
    pub fn total_items(&self) -> usize {
        self.sections.iter().map(|s| s.items.len()).sum()
    }
}

/// 解析 Release 正文中的分类更新说明（自动忽略 `<!-- downloads:start/end -->` 产物区，
/// 对无标准分类标题的普通仓库返回 `None` 以保持 100% 向后兼容）。
#[must_use]
pub fn parse_release_notes(body: &str) -> Option<ParsedReleaseNotes> {
    let cleaned = strip_html_comments_and_downloads(body);
    let mut buckets: [Vec<String>; 4] = Default::default();
    let mut seen: [std::collections::HashSet<String>; 4] = Default::default();
    let mut current: Option<ReleaseCategory> = None;
    let mut in_fence = false;
    let mut misc_count = 0usize;

    for raw in cleaned.lines() {
        let line = raw.trim();
        if line.starts_with("```") || line.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || line.is_empty() {
            continue;
        }

        if let Some(heading) = parse_markdown_heading(line) {
            current = classify_release_heading(heading);
            continue;
        }

        if let Some(n) = extract_misc_fold_count(line) {
            misc_count = misc_count.max(n);
            continue;
        }

        if let Some(cat) = current
            && let Some(item) = parse_list_item(line)
        {
            let norm = item.to_lowercase();
            if seen[cat.index()].insert(norm) {
                buckets[cat.index()].push(item.to_owned());
            }
        }
    }

    let mut sections = Vec::new();
    for cat in ReleaseCategory::ALL {
        let items = std::mem::take(&mut buckets[cat.index()]);
        if !items.is_empty() {
            sections.push(ReleaseSection {
                kind: cat,
                label: cat.label().to_owned(),
                items,
            });
        }
    }

    if sections.is_empty() {
        None
    } else {
        Some(ParsedReleaseNotes {
            sections,
            misc_count,
        })
    }
}

fn strip_html_comments_and_downloads(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n");
    let mut without_downloads = String::with_capacity(normalized.len());
    let mut rest = normalized.as_str();
    loop {
        let lower = rest.to_ascii_lowercase();
        let Some(start) = lower.find("<!-- downloads:start -->") else {
            without_downloads.push_str(rest);
            break;
        };
        without_downloads.push_str(&rest[..start]);
        let after_start = &rest[start + "<!-- downloads:start -->".len()..];
        let after_lower = after_start.to_ascii_lowercase();
        if let Some(end) = after_lower.find("<!-- downloads:end -->") {
            rest = &after_start[end + "<!-- downloads:end -->".len()..];
        } else {
            break;
        }
    }

    // 清除其余不可见 HTML 注释（如 `<!-- exampleapp-commit: ... -->`）
    let mut out = String::with_capacity(without_downloads.len());
    let mut cursor = without_downloads.as_str();
    while let Some(open) = cursor.find("<!--") {
        out.push_str(&cursor[..open]);
        let after_open = &cursor[open + 4..];
        if let Some(close) = after_open.find("-->") {
            cursor = &after_open[close + 3..];
        } else {
            cursor = "";
            break;
        }
    }
    out.push_str(cursor);
    out
}

fn parse_markdown_heading(line: &str) -> Option<&str> {
    let hashes = line.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&hashes) {
        return None;
    }
    let after = &line[hashes..];
    if !after.starts_with(char::is_whitespace) {
        return None;
    }
    let text = after.trim().trim_end_matches('#').trim();
    (!text.is_empty()).then_some(text)
}

fn classify_release_heading(heading: &str) -> Option<ReleaseCategory> {
    let lower = heading.to_lowercase();
    if [
        "移除",
        "删除",
        "下线",
        "破坏性",
        "重大变更",
        "breaking",
        "removed",
        "deprecated",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        return Some(ReleaseCategory::Breaking);
    }
    if ["新功能", "新增功能", "features", "what's new", "added"]
        .iter()
        .any(|kw| lower.contains(kw))
    {
        return Some(ReleaseCategory::Feat);
    }
    if ["bug", "修复", "fixes", "fixed"]
        .iter()
        .any(|kw| lower.contains(kw))
    {
        return Some(ReleaseCategory::Fix);
    }
    if [
        "优化",
        "改进",
        "调整",
        "性能",
        "improvements",
        "enhancements",
        "performance",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
    {
        return Some(ReleaseCategory::Opt);
    }
    None
}

fn parse_list_item(line: &str) -> Option<&str> {
    let rest = line
        .strip_prefix("- ")
        .or_else(|| line.strip_prefix("* "))
        .or_else(|| line.strip_prefix("+ "))
        .or_else(|| line.strip_prefix("• "))
        .or_else(|| {
            let digits = line.bytes().take_while(u8::is_ascii_digit).count();
            if digits == 0 {
                return None;
            }
            let after = &line[digits..];
            after
                .strip_prefix(". ")
                .or_else(|| after.strip_prefix(") "))
        })?;
    let trimmed = rest.trim();
    (!trimmed.is_empty()).then_some(trimmed)
}

fn extract_misc_fold_count(line: &str) -> Option<usize> {
    let stripped = line.trim_start_matches('>').trim();
    if !stripped.contains("杂项") {
        return None;
    }
    let anchor = stripped
        .find("另有")
        .map(|i| i + "另有".len())
        .or_else(|| stripped.find("共").map(|i| i + "共".len()))?;
    let after = stripped[anchor..].trim_start();
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<usize>().ok().filter(|&n| n > 0)
}

/// 将分类更新说明格式化为适合降级卡片的紧凑摘要（最多展示 12 条，各分类均衡分配配额）。
fn format_parsed_release_notes_markdown(notes: &ParsedReleaseNotes, max_items: usize) -> String {
    let total = notes.total_items();
    let n = notes.sections.len();
    let mut alloc: Vec<usize> = if total <= max_items {
        notes.sections.iter().map(|s| s.items.len()).collect()
    } else {
        let min_share = (max_items / n.max(1)).clamp(1, 3);
        let mut a: Vec<usize> = notes
            .sections
            .iter()
            .map(|s| s.items.len().min(min_share))
            .collect();
        let mut rem = max_items.saturating_sub(a.iter().sum::<usize>());
        while rem > 0 {
            let mut progressed = false;
            for (i, sec) in notes.sections.iter().enumerate() {
                if rem == 0 {
                    break;
                }
                if a[i] < sec.items.len() {
                    a[i] += 1;
                    rem -= 1;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        a
    };

    let mut lines = Vec::new();
    let mut shown = 0usize;
    for (i, sec) in notes.sections.iter().enumerate() {
        let take = alloc.get_mut(i).map_or(0, |v| *v);
        if take == 0 {
            continue;
        }
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push(format!("【{}】", sec.label));
        for item in &sec.items[..take] {
            lines.push(format!("• {}", truncate_chars(item, 96)));
        }
        shown += take;
    }
    let hidden = total.saturating_sub(shown);
    if hidden > 0 {
        lines.push(String::new());
        lines.push(format!("另有 {hidden} 项更新，完整日志请查看 GitHub Release"));
    } else if notes.misc_count > 0 {
        lines.push(String::new());
        lines.push(format!("另有 {} 项杂项/细节改动", notes.misc_count));
    }
    lines.join("\n")
}

/// 构建 Release 发布卡片。
#[must_use]
pub fn build_release_card(d: &ReleaseCardData) -> CardSpec {
    let title = if d.name.trim().is_empty() {
        d.tag_name.clone()
    } else {
        truncate_chars(&d.name, 92)
    };
    let mut b = CardSpec::builder(title)
        .tone(if d.prerelease {
            CardTone::Warning
        } else {
            CardTone::Success
        })
        .eyebrow(format_eyebrow(&d.repo, None))
        .badge(if d.prerelease {
            "预发布"
        } else {
            "正式发布"
        })
        .code_field("标签", d.tag_name.clone())
        .field("发布者", format!("@{}", d.author));
    if !d.target.is_empty() {
        b = b.code_field("目标", d.target.clone());
    }
    if d.assets_count > 0 {
        b = b.code_field("附件", format!("{} 个", d.assets_count));
    }
    if let Some(body) = d.body.as_deref().filter(|s| !s.trim().is_empty()) {
        if let Some(parsed) = parse_release_notes(body) {
            b = b
                .body(format_parsed_release_notes_markdown(&parsed, 12))
                .body_max_chars(760);
        } else {
            b = b.body(body.to_owned()).body_max_chars(460);
        }
    }
    let mut row = Vec::new();
    if !d.html_url.is_empty() {
        row.push(CardButton::link("release", "查看发布", d.html_url.clone()).secondary());
    }
    if let Some(mirror_url) = d.body.as_deref().and_then(extract_mirrorchyan_url) {
        row.push(CardButton::link("mirror", "Mirror酱高速下载", mirror_url).secondary());
    }
    if !row.is_empty() {
        b = b.action_row(row);
    }
    b.footnote(d.timestamp.clone()).build()
}

/// 从 Release 正文中提取首个 Mirror酱 高速下载链接（`https://mirrorchyan.com/...`）。
#[must_use]
pub fn extract_mirrorchyan_url(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower
        .find("https://mirrorchyan.com")
        .or_else(|| lower.find("http://mirrorchyan.com"))?;
    let rest = &body[start..];
    let end = rest
        .find(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    ')' | ']' | '>' | '"' | '\'' | '`' | ',' | '，' | '。' | '；'
                )
        })
        .unwrap_or(rest.len());
    let candidate = rest[..end].trim_end_matches(['.', ';', ':']);
    let after_scheme = candidate.find("://")? + 3;
    let host_part = &candidate[after_scheme..];
    let host_len = host_part.find(['/', '?', '#']).unwrap_or(host_part.len());
    if !host_part[..host_len].eq_ignore_ascii_case("mirrorchyan.com") {
        return None;
    }
    Some(candidate.to_owned())
}

/// 新建 Tag 卡片数据。
#[derive(Debug, Clone)]
pub struct TagCardData {
    pub repo: String,
    pub tag_name: String,
    pub creator: String,
    pub default_branch: String,
    pub html_url: String,
    pub timestamp: String,
}

/// 构建新建 Tag 卡片。
#[must_use]
pub fn build_tag_card(d: &TagCardData) -> CardSpec {
    let mut b = CardSpec::builder(format!("新标签 {}", d.tag_name))
        .tone(CardTone::Info)
        .eyebrow(format_eyebrow(&d.repo, None))
        .badge("新标签")
        .code_field("标签", d.tag_name.clone())
        .field("创建者", format!("@{}", d.creator));
    if !d.html_url.is_empty() {
        b = b.action_row(vec![
            CardButton::link("tag", "查看标签", d.html_url.clone()).secondary(),
        ]);
    }
    b.footnote(d.timestamp.clone()).build()
}

/// 构建时间窗聚合摘要（Digest）卡片。
#[must_use]
pub fn build_digest_card(items: &[PendingDigest], timestamp: &str) -> CardSpec {
    let has_danger = items.iter().any(|i| i.tone == CardTone::Danger);
    let tone = if has_danger {
        CardTone::Warning
    } else {
        CardTone::Info
    };
    let mut lines = Vec::new();
    for item in items.iter().take(12) {
        let short_tag = item
            .short_id
            .map(|id| format!(" #r{id}"))
            .unwrap_or_default();
        lines.push(format!(
            "{} [{}{}] {}",
            item.tone.glyph(),
            item.repo_full_name,
            short_tag,
            truncate_chars(&item.summary, 80)
        ));
    }
    if items.len() > 12 {
        lines.push(format!("… 其余 {} 条已折叠", items.len() - 12));
    }

    CardSpec::builder(format!("GitHub 订阅动态汇总（{} 条）", items.len()))
        .tone(tone)
        .eyebrow("GitHub 汇总")
        .badge(format!("{} 条事件", items.len()))
        .body(lines.join("\n"))
        .body_max_chars(1000)
        .footnote(format!(
            "{timestamp} · 使用 /gh pr #rID 或 /gh r #rID <内容> 交互"
        ))
        .build()
}

/// 构建高危写操作二次确认卡片（`Danger` + `待确认` + `SpecifyUsers` 仅限发起者点击）。
#[must_use]
pub fn build_confirmation_card(
    repo: &str,
    short_id: Option<i64>,
    actor_openid: &str,
    summary: &str,
    token: &str,
    expires_hint: &str,
) -> CardSpec {
    let perm = ButtonPermission::specify_users(vec![actor_openid.to_owned()]);
    CardSpec::builder(truncate_chars(summary, 92))
        .tone(CardTone::Danger)
        .eyebrow(format_eyebrow(repo, short_id))
        .badge("待确认")
        .summary_quote("不可逆高危操作：请发起者本人核对目标后点击确认，他人点击将被拒绝。")
        .code_field("仓库", repo)
        .code_field("有效期", expires_hint)
        .action_row(vec![
            CardButton::callback("confirm", "确认执行", format!("gh:confirm:{token}"))
                .danger()
                .permission(perm.clone()),
            CardButton::callback("cancel", "取消", format!("gh:cancel:{token}"))
                .secondary()
                .permission(perm),
        ])
        .footnote("高危写操作以您本人绑定的 GitHub 身份执行并写入宿主审计日志")
        .build()
}

/// 构建 GitHub 绑定状态卡片。
#[must_use]
pub fn build_binding_status_card(status: &GithubBindingStatusResult) -> CardSpec {
    if status.bound {
        let login = status.github_login.as_deref().unwrap_or("未知");
        let mut b = CardSpec::builder(format!("已绑定 @{login}"))
            .tone(CardTone::Success)
            .eyebrow("GitHub 身份")
            .badge("已绑定")
            .code_field("账号", format!("@{login}"));
        if let Some(uid) = status.github_user_id {
            b = b.code_field("用户编号", uid.to_string());
        }
        if !status.scopes.is_empty() {
            b = b.code_field("授权范围", status.scopes.join(", "));
        }
        if let Some(bound_at) = &status.bound_at {
            b = b.field("绑定时间", bound_at.clone());
        }
        b.footnote("明文 OAuth 令牌仅加密托管于宿主，插件无法读取 · 解绑: /gh unbind")
            .build()
    } else {
        CardSpec::builder("尚未绑定 GitHub 账号")
            .tone(CardTone::Neutral)
            .eyebrow("GitHub 身份")
            .badge("未绑定")
            .summary_quote("绑定后可直接以本人身份在 QQ 内回复评论、打标签、批准或合并 PR。")
            .action_row(vec![
                CardButton::command("bind", "开始绑定", "/gh bind")
                    .primary()
                    .enter(true),
            ])
            .footnote("发送 /gh bind 获取一次性安全授权链接")
            .build()
    }
}

/// 构建发起 OAuth 绑定引导卡片（群聊提示 6 位短码防抢绑）。
#[must_use]
pub fn build_start_bind_card(
    authorize_url: &str,
    expires_at: &str,
    is_group: bool,
    requires_confirm_code: bool,
) -> CardSpec {
    let quote = if is_group || requires_confirm_code {
        "为防止群聊抢绑，授权完成后网页会显示 6 位一次性短码，请回到 QQ 发送 /gh confirm <短码> 完成绑定。"
    } else {
        "请在有效期内打开下方链接完成 GitHub OAuth 授权，明文令牌仅加密托管于宿主。"
    };
    CardSpec::builder("授权绑定 GitHub 账号")
        .tone(CardTone::Info)
        .eyebrow("GitHub 授权")
        .badge(if is_group || requires_confirm_code {
            "短码确认"
        } else {
            "直绑"
        })
        .summary_quote(quote)
        .code_field("有效期", expires_at)
        .action_row(vec![
            CardButton::link("auth", "前往 GitHub 授权", authorize_url).outline(),
        ])
        .footnote("切勿将授权链接或一次性短码转发给他人")
        .build()
}

/// 构建订阅列表卡片。
#[must_use]
pub fn build_subscription_list_card(subs: &[Subscription]) -> CardSpec {
    if subs.is_empty() {
        return CardSpec::builder("当前会话暂无 GitHub 订阅")
            .tone(CardTone::Neutral)
            .eyebrow("GitHub 订阅")
            .badge("暂无")
            .summary_quote("使用 /gh watch owner/repo 订阅仓库事件。")
            .footnote("支持 --source app|poll|manual 与 --mode realtime|digest")
            .build();
    }
    let lines: Vec<String> = subs
        .iter()
        .map(|s| {
            let ev_list = s.event_filters();
            let evs = if ev_list.is_empty() {
                "全部".to_owned()
            } else {
                ev_list.join(",")
            };
            let br_list = s.branch_filters();
            let br_part = if br_list.is_empty() {
                String::new()
            } else {
                format!(" · 分支：{}", br_list.join(","))
            };
            format!(
                "• {} · {} / {} · 事件：{}{} · 编号 {}",
                s.repo_full_name,
                s.source.as_str(),
                s.delivery_mode.as_str(),
                evs,
                br_part,
                s.id
            )
        })
        .collect();
    CardSpec::builder(format!("已订阅 {} 个仓库", subs.len()))
        .tone(CardTone::Info)
        .eyebrow("GitHub 订阅")
        .badge(format!("{} 个订阅", subs.len()))
        .body(lines.join("\n"))
        .body_max_chars(1000)
        .footnote("取消订阅: /gh unwatch <owner/repo>")
        .build()
}

/// 构建精简结果/错误提示卡片。
#[must_use]
pub fn build_notice_card(
    tone: CardTone,
    badge: &str,
    title: impl Into<String>,
    detail: impl Into<String>,
    footnote: Option<&str>,
) -> CardSpec {
    let mut b = CardSpec::builder(title)
        .tone(tone)
        .eyebrow("GitHub")
        .badge(badge)
        .summary_quote(detail);
    if let Some(f) = footnote {
        b = b.footnote(f);
    }
    b.build()
}

/// 构建 `/gh help` 分权限指令帮助卡片（普通成员隐藏全部管理员子命令）。
#[must_use]
pub fn build_help_card(is_admin: bool) -> CardSpec {
    let mut sections = vec![
        [
            "**只读验证**",
            "- `/gh verify`（或 `/gh-verify`）  发起只读 GitHub 活跃度验证",
            "- `/gh verify-confirm <短码>`（或 `/gh-confirm <短码>`）  群聊回填 6 位验证短码",
            "- `/gh check`（或 `/gh-check`）  查看本人验证状态",
            "- `/gh verify-repo list`（或 `/gh-repos`）  查看指定验证仓库列表",
        ]
        .join("\n"),
    ];

    if is_admin {
        sections.push(
            [
                "**账号与订阅（管理员）**",
                "- `/gh bind`  绑定管理员 GitHub 账号",
                "- `/gh confirm <短码>`  群聊回填绑定短码",
                "- `/gh whoami`  查看当前绑定状态",
                "- `/gh unbind`  解除账号绑定",
                "- `/gh watch <owner/repo> [--branches main,!wip/*]`  订阅仓库动态（可按分支过滤）",
                "- `/gh unwatch <owner/repo>`  取消仓库订阅",
                "- `/gh list`  查看当前会话订阅",
                "- `/gh verify-repo add/remove <owner/repo>`  增删指定验证仓库",
                "- `/gh check <用户ID>`  查询指定用户验证状态",
            ]
            .join("\n"),
        );
        sections.push(
            [
                "**仓库协作（管理员）**",
                "- `/gh pr <目标>` / `/gh issue <目标>`  查看 PR 或 Issue 详情",
                "- `/gh r <目标> [内容]`  快捷回复评论（支持文字、图文或仅发图片）",
                "- `/gh label <目标> +tag -tag`  增删标签",
                "- `/gh approve <目标> [评语]`  批准 PR",
                "- `/gh merge <目标> [方式]`  合并 PR（需二次确认）",
                "- `/gh close <目标>`  关闭 Issue 或 PR（需二次确认）",
                "- `/gh inbox [数量]`  拉取待读主动通知",
            ]
            .join("\n"),
        );
    }

    let (badge, quote, footnote) = if is_admin {
        (
            "管理员",
            "已展开管理员菜单 · 别名 /github",
            "短 ID #rN 由通知卡片自动分配 · 目标支持 #rN 或 owner/repo#num",
        )
    } else {
        (
            "成员",
            "仅展示可用只读验证指令 · 别名 /github",
            "只读验证仅读取公开资料，临时令牌绝不落盘",
        )
    };

    CardSpec::builder("GitHub 指令帮助")
        .tone(CardTone::Info)
        .eyebrow("GitHub 帮助")
        .badge(badge)
        .summary_quote(quote)
        .body_markdown_raw(sections.join("\n\n"))
        .body_max_chars(1600)
        .footnote(footnote)
        .build()
}
