//! 大厂克制精密风 QQ 卡片 Design System（Linear / GitHub / Vercel / Stripe 风格）。
//!
//! 统一通过可序列化的 [`CardSpec`] 描述五段式卡片（Eyebrow → Header+Badge → Summary Quote →
//! Metadata Fields / Body / Image → Footnote + Actions），供宿主与多语言 Sidecar 共享，
//! 并支持三级自动渲染降级：
//! 1. 原生 Markdown + Inline Keyboard（`NativeMarkdown`）
//! 2. 模板 Markdown + Inline Keyboard（`TemplateMarkdown`）
//! 3. 对齐纯文本卡片（`PlainText`）

mod render;

pub use render::{escape_qq_markdown, qq_cmd_input_tag, truncate_chars};

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::message::{
    ActionType, Button, ButtonAction, ButtonPermission, ButtonRenderData, ButtonRow, ButtonStyle,
    KeyboardPayload,
};

/// 正文默认字符预算（按 Unicode 标量值计数，避免超长 PR/日志刷屏或触发 QQ 消息长度限制）。
pub const DEFAULT_BODY_MAX_CHARS: usize = 1200;

/// 语义色调对应的亮/暗双主题色板常量（供 HTML / OAuth / PNG 卡片渲染复用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TonePalette {
    pub glyph: &'static str,
    pub accent_light: &'static str,
    pub accent_dark: &'static str,
    pub surface_light: &'static str,
    pub surface_dark: &'static str,
}

/// 卡片语义色调。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardTone {
    /// 中性 / 常规信息（`◆`）。
    #[default]
    Neutral,
    /// 进行中 / 状态通知（`●`）。
    Info,
    /// 成功 / 在线 / 通过（`✓`）。
    Success,
    /// 告警 / 需确认 / 配额临近（`△`）。
    Warning,
    /// 失败 / 错误 / 危险操作（`✕`）。
    Danger,
    /// 已合并 / 已发布 / 归档里程碑（`◈`）。
    Merged,
}

impl CardTone {
    /// 返回完整语义微标与亮/暗双主题 hex 色板。
    #[must_use]
    pub const fn palette(self) -> TonePalette {
        match self {
            Self::Neutral => TonePalette {
                glyph: "◆",
                accent_light: "#52525B",
                accent_dark: "#A1A1AA",
                surface_light: "#F4F4F5",
                surface_dark: "#27272A",
            },
            Self::Info => TonePalette {
                glyph: "●",
                accent_light: "#2563EB",
                accent_dark: "#60A5FA",
                surface_light: "#EFF6FF",
                surface_dark: "#172554",
            },
            Self::Success => TonePalette {
                glyph: "✓",
                accent_light: "#16A34A",
                accent_dark: "#4ADE80",
                surface_light: "#F0FDF4",
                surface_dark: "#052E16",
            },
            Self::Warning => TonePalette {
                glyph: "△",
                accent_light: "#D97706",
                accent_dark: "#FBBF24",
                surface_light: "#FFFBEB",
                surface_dark: "#451A03",
            },
            Self::Danger => TonePalette {
                glyph: "✕",
                accent_light: "#DC2626",
                accent_dark: "#F87171",
                surface_light: "#FEF2F2",
                surface_dark: "#450A0A",
            },
            Self::Merged => TonePalette {
                glyph: "◈",
                accent_light: "#7C3AED",
                accent_dark: "#A78BFA",
                surface_light: "#F5F3FF",
                surface_dark: "#2E1065",
            },
        }
    }

    /// 语义微标符号。
    #[must_use]
    pub const fn glyph(self) -> &'static str {
        self.palette().glyph
    }

    /// 亮色主题主色 hex。
    #[must_use]
    pub const fn accent_hex(self) -> &'static str {
        self.palette().accent_light
    }

    /// 暗色主题主色 hex。
    #[must_use]
    pub const fn accent_hex_dark(self) -> &'static str {
        self.palette().accent_dark
    }

    /// 亮色主题浅底色 hex。
    #[must_use]
    pub const fn surface_hex(self) -> &'static str {
        self.palette().surface_light
    }

    /// 暗色主题浅底色 hex。
    #[must_use]
    pub const fn surface_hex_dark(self) -> &'static str {
        self.palette().surface_dark
    }
}

/// 精简 Key-Value 元数据字段。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardField {
    pub key: String,
    pub value: String,
    /// 为 `true` 时在 Markdown 中以行内代码包裹（适合分支名、commit SHA、短 ID）。
    #[serde(default)]
    pub code: bool,
}

impl CardField {
    #[must_use]
    pub fn text(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            code: false,
        }
    }

    #[must_use]
    pub fn code(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            code: true,
        }
    }
}

/// 卡片内嵌图片描述。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardImage {
    pub alt: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width_px: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height_px: Option<u32>,
}

impl CardImage {
    /// 渲染 QQ 原生 Markdown 图片语法：`![alt #Wpx #Hpx](url)`（对 URL 括号与空白编码防逃逸）。
    #[must_use]
    pub fn to_qq_markdown(&self) -> String {
        let mut alt = escape_qq_markdown(&self.alt);
        if self.width_px.is_none() && self.height_px.is_none() && alt.ends_with(']') {
            alt.push('\u{200B}');
        }
        let url = render::encode_markdown_image_url(&self.url);
        match (self.width_px, self.height_px) {
            (Some(w), Some(h)) => format!("![{alt} #{w}px #{h}px]({url})"),
            (Some(w), None) => format!("![{alt} #{w}px]({url})"),
            (None, Some(h)) => format!("![{alt} #{h}px]({url})"),
            (None, None) => format!("![{alt}]({url})"),
        }
    }
}

/// 卡片交互按钮定义（兼顾 Keyboard 渲染与纯文本降级指令提示）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardButton {
    pub id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visited_label: Option<String>,
    #[serde(default)]
    pub style: ButtonStyle,
    pub action_type: ActionType,
    pub data: String,
    #[serde(default)]
    pub permission: ButtonPermission,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enter: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupport_tips: Option<String>,
    /// 纯文本降级模式下展示给用户的等效文本指令提示（如 `/gh merge #r12`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plain_hint: Option<String>,
}

impl CardButton {
    /// 构造 `Callback` 按钮（点击触发 `INTERACTION_CREATE`）。
    #[must_use]
    pub fn callback(
        id: impl Into<String>,
        label: impl Into<String>,
        data: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            visited_label: None,
            style: ButtonStyle::Secondary,
            action_type: ActionType::Callback,
            data: data.into(),
            permission: ButtonPermission::everyone(),
            enter: None,
            reply: None,
            unsupport_tips: None,
            plain_hint: None,
        }
    }

    /// 构造 `Command` 按钮（点击填充或直接发送指令）。
    #[must_use]
    pub fn command(
        id: impl Into<String>,
        label: impl Into<String>,
        command: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            visited_label: None,
            style: ButtonStyle::Secondary,
            action_type: ActionType::Command,
            data: command.into(),
            permission: ButtonPermission::everyone(),
            enter: Some(false),
            reply: None,
            unsupport_tips: None,
            plain_hint: None,
        }
    }

    /// 构造 `Link` 外链按钮。
    #[must_use]
    pub fn link(id: impl Into<String>, label: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            visited_label: None,
            style: ButtonStyle::Outline,
            action_type: ActionType::Link,
            data: url.into(),
            permission: ButtonPermission::everyone(),
            enter: None,
            reply: None,
            unsupport_tips: None,
            plain_hint: None,
        }
    }

    #[must_use]
    pub const fn style(mut self, style: ButtonStyle) -> Self {
        self.style = style;
        self
    }

    #[must_use]
    pub const fn primary(self) -> Self {
        self.style(ButtonStyle::Primary)
    }

    #[must_use]
    pub const fn outline(self) -> Self {
        self.style(ButtonStyle::Outline)
    }

    #[must_use]
    pub const fn danger(self) -> Self {
        self.style(ButtonStyle::Danger)
    }

    #[must_use]
    pub const fn secondary(self) -> Self {
        self.style(ButtonStyle::Secondary)
    }

    #[must_use]
    pub fn visited_label(mut self, label: impl Into<String>) -> Self {
        self.visited_label = Some(label.into());
        self
    }

    #[must_use]
    pub fn permission(mut self, permission: ButtonPermission) -> Self {
        self.permission = permission;
        self
    }

    #[must_use]
    pub fn managers_only(mut self) -> Self {
        self.permission = ButtonPermission::managers_only();
        self
    }

    #[must_use]
    pub const fn enter(mut self, enter: bool) -> Self {
        self.enter = Some(enter);
        self
    }

    #[must_use]
    pub const fn reply(mut self, reply: bool) -> Self {
        self.reply = Some(reply);
        self
    }

    #[must_use]
    pub fn plain_hint(mut self, hint: impl Into<String>) -> Self {
        self.plain_hint = Some(hint.into());
        self
    }

    /// 转换为 QQ OpenAPI 原始 [`Button`]。
    #[must_use]
    pub fn to_qq_button(&self) -> Button {
        Button {
            id: self.id.clone(),
            render_data: ButtonRenderData {
                label: self.label.clone(),
                visited_label: self
                    .visited_label
                    .clone()
                    .unwrap_or_else(|| self.label.clone()),
                style: self.style,
            },
            action: ButtonAction {
                action_type: self.action_type,
                permission: self.permission.clone(),
                data: self.data.clone(),
                reply: self.reply,
                enter: self.enter,
                anchor: None,
                unsupport_tips: self.unsupport_tips.clone(),
            },
        }
    }
}

/// 卡片三级渲染降级模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RenderMode {
    /// 由宿主按 Bot 权限自动尝试：`NativeMarkdown` → `TemplateMarkdown` → `PlainText`。
    #[default]
    Auto,
    /// 强制原生 Markdown + Inline Keyboard。
    NativeMarkdown,
    /// 强制模板 Markdown + Inline Keyboard。
    TemplateMarkdown,
    /// 强制纯文本卡片。
    PlainText,
}

/// 卡片槽位到 QQ 后台 Markdown 模板变量名的映射表。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateParamMapping {
    pub eyebrow: Option<String>,
    pub title: Option<String>,
    pub badge: Option<String>,
    pub summary: Option<String>,
    pub fields: Option<String>,
    pub body: Option<String>,
    pub image: Option<String>,
    pub footnote: Option<String>,
}

impl Default for TemplateParamMapping {
    fn default() -> Self {
        Self {
            eyebrow: Some("eyebrow".to_owned()),
            title: Some("title".to_owned()),
            badge: Some("badge".to_owned()),
            summary: Some("summary".to_owned()),
            fields: Some("fields".to_owned()),
            body: Some("body".to_owned()),
            image: Some("image".to_owned()),
            footnote: Some("footnote".to_owned()),
        }
    }
}

/// 大厂视觉克制规范软告警（不违反 QQ 协议硬上限，用于审查与 CI 提示）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnterpriseWarning {
    /// 单卡主操作按钮（`Primary`）超过 1 个，会稀释视觉焦点。
    MultiplePrimaryButtons { count: usize },
    /// 单行按钮超过推荐的 3 个，在移动端易截断文字。
    RowExceedsRecommendedColumns {
        row_index: usize,
        count: usize,
        recommended_max: usize,
    },
    /// 元数据字段超过推荐的 8 项，信息密度过高。
    TooManyFields {
        count: usize,
        recommended_max: usize,
    },
    /// 按钮文案过长（超过 16 字符），移动端易换行或省略。
    LongButtonLabel {
        row_index: usize,
        button_id: String,
        chars: usize,
    },
}

const fn default_true() -> bool {
    true
}

/// 可序列化的五段式大厂风卡片规范。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardSpec {
    #[serde(default)]
    pub tone: CardTone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eyebrow: Option<String>,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub badge: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_quote: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<CardField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_markdown: Option<String>,
    /// 默认 `true`：自动转义 `body_markdown` 防止外部用户输入（如 Issue/PR 评论）破坏卡片布局。
    #[serde(default = "default_true")]
    pub escape_body: bool,
    /// 正文最大字符预算（`None` 时使用 [`DEFAULT_BODY_MAX_CHARS`]）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_max_chars: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<CardImage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub footnote: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<Vec<CardButton>>,
}

impl CardSpec {
    /// 创建链式 [`CardBuilder`]。
    #[must_use]
    pub fn builder(title: impl Into<String>) -> CardBuilder {
        CardBuilder::new(title)
    }

    /// 校验 QQ 官方硬性协议约束（非空标题 + 最多 5×5 按钮 + 非空按钮 `id`/`label`）。
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.title.trim().is_empty() {
            return Err(ValidationError::EmptyField { field: "title" });
        }
        if let Some(kb) = self.build_keyboard() {
            kb.validate()?;
        }
        Ok(())
    }

    /// 在执行硬性校验的基础上，额外输出大厂设计规范软告警：
    /// - 单卡 `Primary` 按钮建议 ≤ 1 个
    /// - 每行按钮建议 1~3 个
    /// - `fields` 建议 ≤ 8 项
    /// - 按钮 `label` 建议 ≤ 16 字符
    pub fn validate_enterprise(&self) -> Result<Vec<EnterpriseWarning>, ValidationError> {
        self.validate()?;
        let mut warnings = Vec::new();
        let mut primary_count = 0usize;

        for (row_index, row) in self.actions.iter().enumerate() {
            if row.len() > 3 {
                warnings.push(EnterpriseWarning::RowExceedsRecommendedColumns {
                    row_index,
                    count: row.len(),
                    recommended_max: 3,
                });
            }
            for btn in row {
                if btn.style == ButtonStyle::Primary {
                    primary_count += 1;
                }
                let chars = btn.label.chars().count();
                if chars > 16 {
                    warnings.push(EnterpriseWarning::LongButtonLabel {
                        row_index,
                        button_id: btn.id.clone(),
                        chars,
                    });
                }
            }
        }

        if primary_count > 1 {
            warnings.push(EnterpriseWarning::MultiplePrimaryButtons {
                count: primary_count,
            });
        }
        if self.fields.len() > 8 {
            warnings.push(EnterpriseWarning::TooManyFields {
                count: self.fields.len(),
                recommended_max: 8,
            });
        }

        Ok(warnings)
    }

    /// 若存在交互按钮，生成 QQ Inline Keyboard 载荷。
    #[must_use]
    pub fn build_keyboard(&self) -> Option<KeyboardPayload> {
        if self.actions.is_empty() {
            return None;
        }
        let rows = self
            .actions
            .iter()
            .map(|row| ButtonRow {
                buttons: row.iter().map(CardButton::to_qq_button).collect(),
            })
            .collect();
        Some(KeyboardPayload::inline(rows))
    }
}

/// [`CardSpec`] 链式构造器。
#[derive(Debug, Clone)]
pub struct CardBuilder {
    spec: CardSpec,
}

impl CardBuilder {
    #[must_use]
    pub fn new(title: impl Into<String>) -> Self {
        Self {
            spec: CardSpec {
                tone: CardTone::Neutral,
                eyebrow: None,
                title: title.into(),
                badge: None,
                summary_quote: None,
                fields: Vec::new(),
                body_markdown: None,
                escape_body: true,
                body_max_chars: None,
                image: None,
                footnote: None,
                actions: Vec::new(),
            },
        }
    }

    #[must_use]
    pub const fn tone(mut self, tone: CardTone) -> Self {
        self.spec.tone = tone;
        self
    }

    #[must_use]
    pub fn eyebrow(mut self, eyebrow: impl Into<String>) -> Self {
        self.spec.eyebrow = Some(eyebrow.into());
        self
    }

    #[must_use]
    pub fn badge(mut self, badge: impl Into<String>) -> Self {
        self.spec.badge = Some(badge.into());
        self
    }

    #[must_use]
    pub fn summary_quote(mut self, quote: impl Into<String>) -> Self {
        self.spec.summary_quote = Some(quote.into());
        self
    }

    #[must_use]
    pub fn field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.spec.fields.push(CardField::text(key, value));
        self
    }

    #[must_use]
    pub fn code_field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.spec.fields.push(CardField::code(key, value));
        self
    }

    /// 设置正文（默认开启自动安全转义）。
    #[must_use]
    pub fn body(mut self, body: impl Into<String>) -> Self {
        self.spec.body_markdown = Some(body.into());
        self.spec.escape_body = true;
        self
    }

    /// 设置已由调用方保证安全的原生 Markdown 正文（跳过自动转义）。
    #[must_use]
    pub fn body_markdown_raw(mut self, body: impl Into<String>) -> Self {
        self.spec.body_markdown = Some(body.into());
        self.spec.escape_body = false;
        self
    }

    #[must_use]
    pub const fn body_max_chars(mut self, max_chars: usize) -> Self {
        self.spec.body_max_chars = Some(max_chars);
        self
    }

    #[must_use]
    pub fn image(mut self, image: CardImage) -> Self {
        self.spec.image = Some(image);
        self
    }

    #[must_use]
    pub fn footnote(mut self, footnote: impl Into<String>) -> Self {
        self.spec.footnote = Some(footnote.into());
        self
    }

    #[must_use]
    pub fn action_row(mut self, buttons: Vec<CardButton>) -> Self {
        self.spec.actions.push(buttons);
        self
    }

    #[must_use]
    pub fn build(self) -> CardSpec {
        self.spec
    }

    /// 构造并立即执行硬性协议校验。
    pub fn try_build(self) -> Result<CardSpec, ValidationError> {
        self.spec.validate()?;
        Ok(self.spec)
    }
}
