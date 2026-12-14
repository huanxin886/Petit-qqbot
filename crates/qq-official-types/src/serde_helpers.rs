//! 针对 QQ 官方接口字段类型不稳定的容错 serde 辅助函数。

use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};

/// 同时兼容字符串与整数形式的时间戳/标识字段。
///
/// QQ 官方群聊消息使用 ISO-8601 字符串，而 `GROUP_ADD_ROBOT`、`FRIEND_ADD` 等生命周期事件
/// 以及部分响应在文档和线上会返回整数 Unix 时间戳；统一转为 `String` 可避免反序列化中断。
pub fn deserialize_flexible_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrNum {
        Str(String),
        U64(u64),
        I64(i64),
        Null,
    }

    match StringOrNum::deserialize(deserializer)? {
        StringOrNum::Str(s) => Ok(s),
        StringOrNum::U64(n) => Ok(n.to_string()),
        StringOrNum::I64(n) => Ok(n.to_string()),
        StringOrNum::Null => Ok(String::new()),
    }
}

/// 同时兼容整数与十进制字符串形式的 `u64`（例如 AccessToken 的 `expires_in`）。
pub fn deserialize_u64_flexible<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr {
        U64(u64),
        Str(String),
    }

    match NumOrStr::deserialize(deserializer)? {
        NumOrStr::U64(n) => Ok(n),
        NumOrStr::Str(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| serde::de::Error::custom(format!("invalid unsigned integer string: {s}"))),
    }
}

/// 宽松反序列化可选字符串字段（兼容字符串、整数、布尔值或 `null`，避免平台灰度类型变更导致事件落入 `Unknown`）。
pub fn deserialize_opt_flexible_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match val {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(s)) => Some(s),
        Some(serde_json::Value::Number(n)) => Some(n.to_string()),
        Some(serde_json::Value::Bool(b)) => Some(b.to_string()),
        Some(other) => Some(other.to_string()),
    })
}

/// 宽松反序列化可选整数 `i64`（兼容数字、数字字符串或异常值静默回退 `None`，保障群消息事件零丢包）。
pub fn deserialize_opt_flexible_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(serde_json::Value::Number(n)) => n.as_i64(),
        Some(serde_json::Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    })
}

/// 容错反序列化数组字段：接受缺省、`null`、非数组回退为空 `Vec`，并跳过数组中单个格式异常元素，
/// 防止 QQ 灰度字段异常导致整个事件反序列化失败而跌入 `QqEvent::Unknown`。
pub fn deserialize_lenient_vec<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        Some(serde_json::Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                if let Ok(parsed) = serde_json::from_value::<T>(item) {
                    out.push(parsed);
                }
            }
            Ok(out)
        }
        _ => Ok(Vec::new()),
    }
}

/// 容错反序列化可选对象字段：接受缺省、`null` 或意外标量（异常时安全回退 `None` 而非破坏整条事件）。
pub fn deserialize_lenient_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(other) => Ok(serde_json::from_value::<T>(other).ok()),
    }
}
