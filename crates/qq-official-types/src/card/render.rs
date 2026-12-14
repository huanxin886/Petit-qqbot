//! [`CardSpec`] 三级渲染降级实现（原生 Markdown / 模板 Markdown / 对齐纯文本）与转义/截断工具。

use crate::card::{CardImage, CardSpec, DEFAULT_BODY_MAX_CHARS, TemplateParamMapping};
use crate::message::{ActionType, KeyboardPayload, MarkdownParam, MarkdownPayload};

/// 零宽空格，用于在 QQ iOS / Android / 桌面客户端之间保持一致的 Markdown 空行留白。
///
/// QQ 客户端会折叠连续换行 `\n\n`，插入单独一行 `\u{200B}` 是多端验证稳定的排版留白方式。
const SPACER_LINE: &str = "\u{200B}";

impl CardSpec {
    /// 渲染为原生 Markdown + 可选 Inline Keyboard（使用 `\u{200B}` 保持多端段间留白）。
    #[must_use]
    pub fn render_native_markdown(&self) -> (MarkdownPayload, Option<KeyboardPayload>) {
        let mut sections: Vec<String> = Vec::new();

        // 1 & 2. Eyebrow + 标题与徽章
        let mut header = String::new();
        if let Some(eyebrow) = non_blank(self.eyebrow.as_deref()) {
            header.push_str(&escape_qq_markdown(eyebrow));
            header.push('\n');
        }
        header.push_str("### ");
        header.push_str(self.tone.glyph());
        header.push(' ');
        header.push_str(&escape_qq_markdown(self.title.trim()));
        if let Some(badge) = non_blank(self.badge.as_deref()) {
            header.push_str("  `");
            header.push_str(&escape_inline_code(badge));
            header.push('`');
        }
        sections.push(header);

        // 3. 状态引用条
        if let Some(summary) = non_blank(self.summary_quote.as_deref()) {
            let quoted = summary
                .lines()
                .map(|line| format!("> {}", escape_qq_markdown(line.trim())))
                .collect::<Vec<_>>()
                .join("\n");
            sections.push(quoted);
        }

        // 4a. 元数据字段
        if !self.fields.is_empty() {
            sections.push(self.format_fields_markdown());
        }

        // 4b. 正文（先截断再按配置转义，避免截断在转义反斜杠中间）
        if let Some(body) = self.formatted_body_markdown() {
            sections.push(body);
        }

        // 4c. 图片
        if let Some(image) = &self.image {
            sections.push(image.to_qq_markdown());
        }

        // 5. 拼接各段落：引用块后严禁插入 `\u{200B}`，必须以标准空行 `\n\n` 闭合 CommonMark 引用块；
        // 非引用块段间保留 `\n\u{200B}\n` 以避免 QQ 客户端折叠留白。
        let mut content = String::new();
        for (idx, section) in sections.iter().enumerate() {
            if idx > 0 {
                if ends_with_blockquote(&sections[idx - 1]) {
                    content.push_str("\n\n");
                } else {
                    content.push('\n');
                    content.push_str(SPACER_LINE);
                    content.push('\n');
                }
            }
            content.push_str(section);
        }

        // 6. 页脚角标说明：以 `***` 分隔后渲染为引用块角标（NTQQ 暗/亮主题下自然呈小号灰字）。
        if let Some(footnote) = non_blank(self.footnote.as_deref()) {
            if ends_with_blockquote(&content) {
                content.push_str("\n\n***\n");
            } else {
                content.push_str("\n***\n");
            }
            let quoted_footnote = footnote
                .lines()
                .map(|line| format!("> {}", escape_qq_markdown(line.trim())))
                .collect::<Vec<_>>()
                .join("\n");
            content.push_str(&quoted_footnote);
        }
        (MarkdownPayload::native(content), self.build_keyboard())
    }

    /// 渲染为模板 Markdown + 可选 Inline Keyboard。
    #[must_use]
    pub fn render_template_markdown(
        &self,
        template_id: impl Into<String>,
        mapping: &TemplateParamMapping,
    ) -> (MarkdownPayload, Option<KeyboardPayload>) {
        let mut params = Vec::new();
        let mut push_if = |slot: &Option<String>, value: Option<String>| {
            if let Some(key) = slot {
                if let Some(val) = value {
                    if !key.trim().is_empty() && !val.is_empty() {
                        params.push(MarkdownParam::single(key.clone(), val));
                    }
                }
            }
        };

        push_if(
            &mapping.eyebrow,
            non_blank(self.eyebrow.as_deref()).map(escape_qq_markdown),
        );
        push_if(
            &mapping.title,
            Some(format!(
                "{} {}",
                self.tone.glyph(),
                escape_qq_markdown(self.title.trim())
            )),
        );
        push_if(
            &mapping.badge,
            non_blank(self.badge.as_deref()).map(escape_inline_code),
        );
        push_if(
            &mapping.summary,
            non_blank(self.summary_quote.as_deref()).map(escape_qq_markdown),
        );
        push_if(
            &mapping.fields,
            if self.fields.is_empty() {
                None
            } else {
                Some(self.format_fields_markdown())
            },
        );
        push_if(&mapping.body, self.formatted_body_markdown());
        push_if(
            &mapping.image,
            self.image.as_ref().map(CardImage::to_qq_markdown),
        );
        push_if(
            &mapping.footnote,
            non_blank(self.footnote.as_deref()).map(escape_qq_markdown),
        );

        (
            MarkdownPayload::template(template_id, params),
            self.build_keyboard(),
        )
    }

    /// 渲染为克制对齐的纯文本卡片（无 Markdown 权限时的最终兜底）。
    #[must_use]
    pub fn render_plain_text(&self) -> String {
        let mut lines: Vec<String> = Vec::new();

        if let Some(eyebrow) = non_blank(self.eyebrow.as_deref()) {
            lines.push(eyebrow.to_owned());
        }

        let mut title_line = format!("{} {}", self.tone.glyph(), self.title.trim());
        if let Some(badge) = non_blank(self.badge.as_deref()) {
            title_line.push_str(&format!("  [{badge}]"));
        }
        lines.push(title_line);

        if let Some(summary) = non_blank(self.summary_quote.as_deref()) {
            for s in summary.lines() {
                lines.push(format!("│ {}", s.trim()));
            }
        }

        if !self.fields.is_empty() {
            lines.push(String::new());
            let key_width = self
                .fields
                .iter()
                .map(|f| f.key.chars().count())
                .max()
                .unwrap_or(0)
                .min(16);
            for field in &self.fields {
                let pad = key_width.saturating_sub(field.key.chars().count());
                let spaces = " ".repeat(pad);
                if field.code {
                    lines.push(format!("{}{} : `{}`", field.key, spaces, field.value));
                } else {
                    lines.push(format!("{}{} : {}", field.key, spaces, field.value));
                }
            }
        }

        if let Some(body) = non_blank(self.body_markdown.as_deref()) {
            let budget = self.body_max_chars.unwrap_or(DEFAULT_BODY_MAX_CHARS);
            lines.push(String::new());
            lines.push(truncate_chars(body, budget));
        }

        if let Some(image) = &self.image {
            lines.push(format!("[图片: {}] {}", image.alt, image.url));
        }

        let hints = self.collect_plain_action_hints();
        if !hints.is_empty() {
            lines.push(String::new());
            lines.push(format!("操作: {}", hints.join("  |  ")));
        }

        if let Some(footnote) = non_blank(self.footnote.as_deref()) {
            lines.push("────────────────".to_owned());
            lines.push(footnote.to_owned());
        }

        lines.join("\n")
    }

    fn format_fields_markdown(&self) -> String {
        self.fields
            .iter()
            .map(|f| {
                let k = escape_qq_markdown(&f.key);
                if f.code {
                    format!("**{k}**  `{}`", escape_inline_code(&f.value))
                } else {
                    format!("**{k}**  {}", escape_qq_markdown(&f.value))
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn formatted_body_markdown(&self) -> Option<String> {
        let raw = non_blank(self.body_markdown.as_deref())?;
        let budget = self.body_max_chars.unwrap_or(DEFAULT_BODY_MAX_CHARS);
        let truncated = truncate_chars(raw, budget);
        if self.escape_body {
            Some(escape_qq_markdown(&truncated))
        } else {
            Some(truncated)
        }
    }

    fn collect_plain_action_hints(&self) -> Vec<String> {
        let mut hints = Vec::new();
        for row in &self.actions {
            for btn in row {
                if let Some(hint) = non_blank(btn.plain_hint.as_deref()) {
                    hints.push(format!("{} ({hint})", btn.label));
                    continue;
                }
                match btn.action_type {
                    ActionType::Command => hints.push(format!("{} ({})", btn.label, btn.data)),
                    ActionType::Link => hints.push(format!("{}: {}", btn.label, btn.data)),
                    ActionType::Callback => {}
                }
            }
        }
        hints
    }
}

/// 上下文感知的 QQ 原生 Markdown 防注入转义。
///
/// NTQQ 官方 Markdown 解析器不会反转义 `\[` `\]` `\(` `\)` `\<` `\>` `\|` `\#` 等反斜杠序列，
/// 因此本函数改用零宽空格 `\u{200B}` 精准打断危险语法，保留普通 `[rbac]`、`PR #42`、`a | b`、
/// `群聊 (short_code)` 与词内 `super_admins` 的干净显示：
/// 1. 链接/图片/引用定义：`](` → `]\u{200B}(`、`]:` → `]\u{200B}:`、`![` → `!\u{200B}[`。
/// 2. HTML / QQ 交互标签与自动链接：`<` → `<\u{200B}`。
/// 3. 仅行首（忽略前导空格/Tab）打断 1~6 个 `#`（后跟空白或行尾）、`>` 与 3+ 水平分割线（`*`/`-`/`_`）。
/// 4. 行内强调/代码定界符：仅对 `*`、`~`、`` ` `` 与非词内 `_` 加 `\`；仅当 `\` 紧邻 `*`/`_`/`~`/`` ` ``/`\` 时转义为 `\\`。
#[must_use]
pub fn escape_qq_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    let mut first_line = true;
    for raw_line in input.split('\n') {
        if !first_line {
            out.push('\n');
        }
        first_line = false;

        let (line, has_cr) = match raw_line.strip_suffix('\r') {
            Some(stripped) => (stripped, true),
            None => (raw_line, false),
        };
        escape_markdown_line(line, &mut out);
        if has_cr {
            out.push('\r');
        }
    }
    out
}

fn escape_markdown_line(line: &str, out: &mut String) {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return;
    }

    let zwsp_after = find_line_start_break_index(&chars);
    for (i, &ch) in chars.iter().enumerate() {
        let prev = i.checked_sub(1).and_then(|p| chars.get(p).copied());
        let next = chars.get(i + 1).copied();

        match ch {
            ']' => {
                out.push(']');
                if matches!(next, Some('(' | ':')) {
                    out.push('\u{200B}');
                }
            }
            '!' => {
                out.push('!');
                if next == Some('[') {
                    out.push('\u{200B}');
                }
            }
            '<' => {
                out.push('<');
                out.push('\u{200B}');
            }
            '*' | '~' | '`' => {
                out.push('\\');
                out.push(ch);
            }
            '_' => {
                let intraword = prev.is_some_and(|c| c.is_ascii_alphanumeric())
                    && next.is_some_and(|c| c.is_ascii_alphanumeric());
                if !intraword {
                    out.push('\\');
                }
                out.push('_');
            }
            '\\' => {
                if matches!(next, Some('*' | '_' | '~' | '`' | '\\')) {
                    out.push('\\');
                }
                out.push('\\');
            }
            _ => out.push(ch),
        }

        if zwsp_after == Some(i) {
            out.push('\u{200B}');
        }
    }
}

fn find_line_start_break_index(chars: &[char]) -> Option<usize> {
    let first = chars.iter().position(|&c| c != ' ' && c != '\t')?;
    match chars[first] {
        '#' => {
            let hashes = chars[first..].iter().take_while(|&&c| c == '#').count();
            let after = first + hashes;
            if (1..=6).contains(&hashes)
                && (after == chars.len() || matches!(chars[after], ' ' | '\t'))
            {
                return Some(after - 1);
            }
        }
        '>' => return Some(first),
        marker @ ('*' | '-' | '_') => {
            let mut count = 0usize;
            let mut only_marker_or_ws = true;
            for &c in &chars[first..] {
                if c == marker {
                    count += 1;
                } else if c != ' ' && c != '\t' {
                    only_marker_or_ws = false;
                    break;
                }
            }
            if only_marker_or_ws && count >= 3 {
                return Some(first);
            }
        }
        _ => {}
    }
    None
}

/// 构造 QQ 官方 Markdown 点击填入指令标签 `<qqbot-cmd-input ... />`。
///
/// - `text` 与 `show` 均按 Unicode 标量值安全截断至最多 100 字符（不追加省略号以免破坏指令），
///   并按 QQ 机器人官方文档统一执行严格 RFC 3986 百分号编码（空格编码为 `%20`，**绝不使用 `+`**，
///   防止含 `%`/`"`/特殊字符时客户端 `URLDecode` 异常）。
/// - `show` 缺省或空白时默认回退为截断后的 `text` 原文后再编码。
/// - **兼容性提示**：部分 NTQQ 客户端版本对 `text` 中带空格的 `%20` 解码存在差异（可能将 `%20`
///   原样填入输入框），建议优先用于无空格单指令并在目标客户端实机确认。
#[must_use]
pub fn qq_cmd_input_tag(text: &str, show: Option<&str>, reference: bool) -> String {
    const MAX_CMD_CHARS: usize = 100;
    let clipped_text: String = text.trim().chars().take(MAX_CMD_CHARS).collect();
    let encoded_text = percent_encode_rfc3986(&clipped_text);
    let raw_show: String = show.map(str::trim).filter(|s| !s.is_empty()).map_or_else(
        || clipped_text.clone(),
        |s| s.chars().take(MAX_CMD_CHARS).collect(),
    );
    let encoded_show = percent_encode_rfc3986(&raw_show);
    let ref_flag = if reference { "true" } else { "false" };
    format!(
        "<qqbot-cmd-input text=\"{encoded_text}\" show=\"{encoded_show}\" reference=\"{ref_flag}\" />"
    )
}

fn percent_encode_rfc3986(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 0x0F) as usize]));
        }
    }
    out
}

pub(super) fn encode_markdown_image_url(url: &str) -> String {
    let mut out = String::with_capacity(url.len());
    for ch in url.chars() {
        match ch {
            '(' => out.push_str("%28"),
            ')' => out.push_str("%29"),
            c if c.is_whitespace() => out.push_str("%20"),
            _ => out.push(ch),
        }
    }
    out
}

/// 按 Unicode 标量值（`char`）安全截断文本，超出预算时以单字符省略号 `…` 结尾。
///
/// 不变量：当 `max_chars > 0` 且发生截断时，返回字符串的 `chars().count() == max_chars`。
#[must_use]
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut iter = input.chars();
    let prefix: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_none() {
        return prefix;
    }
    if max_chars == 1 {
        return "…".to_owned();
    }
    let mut truncated: String = prefix.chars().take(max_chars - 1).collect();
    truncated.push('…');
    truncated
}

fn escape_inline_code(input: &str) -> String {
    // QQ 客户端行内代码不支持反斜杠转义反引号，替换为单引号避免闭合提前中断。
    input.replace('`', "'").replace(['\r', '\n'], " ")
}

fn non_blank(input: Option<&str>) -> Option<&str> {
    input.map(str::trim).filter(|s| !s.is_empty())
}

fn ends_with_blockquote(section: &str) -> bool {
    section
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .is_some_and(|l| l.trim_start().starts_with('>'))
}
