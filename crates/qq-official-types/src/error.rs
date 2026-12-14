//! 协议模型校验错误定义。

use thiserror::Error;

/// QQ 官方协议约束或卡片结构校验失败错误。
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// 字段为空或仅包含空白字符。
    #[error("field `{field}` must not be empty")]
    EmptyField { field: &'static str },

    /// Keyboard 既未指定模板 `id` 也未提供内联 `content`。
    #[error("keyboard payload must specify either template `id` or inline `content`")]
    EmptyKeyboard,

    /// Keyboard 行数超过 QQ 官方上限（5 行）。
    #[error("keyboard has {actual} rows, exceeding maximum of {max}")]
    TooManyKeyboardRows { actual: usize, max: usize },

    /// Keyboard 存在空行（QQ OpenAPI 会拒绝空按钮行）。
    #[error("keyboard row {row_index} must contain at least 1 button")]
    EmptyKeyboardRow { row_index: usize },

    /// 单行按钮数超过 QQ 官方上限（5 键）。
    #[error("keyboard row {row_index} has {actual} buttons, exceeding maximum of {max}")]
    TooManyButtonsInRow {
        row_index: usize,
        actual: usize,
        max: usize,
    },

    /// 按钮缺少必填的 `id` 或 `label`。
    #[error("keyboard button at row {row_index}, col {col_index} has empty `{field}`")]
    EmptyButtonField {
        row_index: usize,
        col_index: usize,
        field: &'static str,
    },

    /// 富媒体上传既未提供 `url` 也未提供 `file_data`。
    #[error("upload media request must specify either `url` or `file_data`")]
    MissingMediaSource,
}
