//! Sidecar 日志单行 `4 KiB` UTF-8 安全截断、令牌桶限流与诊断环形缓冲。

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// 单行日志允许的最大字节数（`4 KiB`），超出部分按 UTF-8 字符边界安全截断。
pub const MAX_LOG_LINE_BYTES: usize = 4 * 1024;
/// 每个插件默认保留的最近日志条数（供 Admin API 诊断）。
pub const DEFAULT_LOG_RING_CAPACITY: usize = 200;

/// 子进程输出流来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogStream {
    Stdout,
    Stderr,
}

impl LogStream {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }
}

/// 环形缓冲中的单条诊断日志。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub ts: DateTime<Utc>,
    pub stream: LogStream,
    pub line: String,
    pub truncated: bool,
}

/// 有界日志环形缓冲区。
#[derive(Debug, Clone)]
pub struct LogRingBuffer {
    capacity: usize,
    entries: VecDeque<LogEntry>,
}

impl LogRingBuffer {
    /// 创建指定容量的环形缓冲区（最小为 `1`）。
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            entries: VecDeque::with_capacity(cap),
        }
    }

    /// 推入一条日志，超出容量时淘汰最旧条目。
    pub fn push(&mut self, entry: LogEntry) {
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(entry);
    }

    /// 读取最近 `limit` 条日志（按时间升序返回）。
    #[must_use]
    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        let count = limit.min(self.entries.len());
        let skip = self.entries.len().saturating_sub(count);
        self.entries.iter().skip(skip).cloned().collect()
    }

    /// 返回当前缓冲条目数。
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 判断缓冲区是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// 按字节上限在合法 UTF-8 字符边界处截断单行日志（并剥离末尾 `\r\n`）。
#[must_use]
pub fn truncate_utf8_bytes(raw: &str, max_bytes: usize) -> (String, bool) {
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.len() <= max_bytes {
        return (trimmed.to_owned(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 16);
    out.push_str(&trimmed[..end]);
    out.push_str("...[truncated]");
    (out, true)
}

/// 轻量令牌桶限流器，防止异常插件死循环输出刷爆宿主 `tracing` 与磁盘日志。
#[derive(Debug)]
pub struct LogRateLimiter {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
    dropped_since_last_ok: u64,
}

impl LogRateLimiter {
    /// 构造限流器（`burst` 为突发容量，`rate_per_sec` 为稳态每秒放行行数）。
    #[must_use]
    pub fn new(burst: u32, rate_per_sec: u32) -> Self {
        let cap = f64::from(burst.max(1));
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: f64::from(rate_per_sec.max(1)),
            last_refill: Instant::now(),
            dropped_since_last_ok: 0,
        }
    }

    /// 尝试消耗 1 个令牌；放行时返回 `Some(自上次放行以来被丢弃的行数)`，限流时返回 `None`。
    pub fn try_acquire(&mut self, now: Instant) -> Option<u64> {
        let elapsed = now.saturating_duration_since(self.last_refill);
        if elapsed > Duration::ZERO {
            self.tokens =
                (self.tokens + elapsed.as_secs_f64() * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            let dropped = self.dropped_since_last_ok;
            self.dropped_since_last_ok = 0;
            Some(dropped)
        } else {
            self.dropped_since_last_ok = self.dropped_since_last_ok.saturating_add(1);
            None
        }
    }
}
