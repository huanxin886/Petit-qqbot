//! SQLite WAL 独占单写者 + 只读连接池异步存储层。
//!
//! 为什么采用单写者 OS 线程 + 独立 `SQLITE_OPEN_READ_ONLY` 连接池：
//! - SQLite WAL 模式下同一时刻仅允许一个写事务，串行化到独立写线程能彻底避免多线程 `SQLITE_BUSY` 竞争。
//! - 读连接强制 `SQLITE_OPEN_READ_ONLY` 与 `PRAGMA query_only = ON`，并发读不阻塞写者，写者也不阻塞读快照。
//! - 写请求经有界 `tokio::sync::mpsc` 通道施加背压，读请求经 `tokio::sync::Semaphore` + `spawn_blocking`
//!   卸载，确保绝不阻塞 Tokio async worker 线程。

mod error_models;
pub mod models;
mod ops_access;
mod ops_errors;
mod ops_events;
mod ops_github;
mod ops_join_gate;
mod ops_metrics;
mod ops_storage;
mod ops_tickets;
mod ops_v7;
mod ops_verify;
mod schema;

pub use ops_access::AccessPolicyRuleRecord;
pub use ops_errors::{
    ConsentUpdateOutcome, DEFAULT_ERROR_INCIDENT_LIMIT, ErrorConsentStatus, ErrorIncident,
    ErrorIncidentCounts, ErrorIncidentFilter, ErrorResolutionStatus, MAX_ERROR_INCIDENT_LIMIT,
    ReserveNotifyOutcome,
};
pub use ops_events::{SendIdempotencyRecord, SendIdempotencyReserve};
pub use ops_join_gate::{
    GroupJoinGateGroupOverride, GroupJoinVerificationRecord, NewGroupJoinVerification,
};
pub use ops_metrics::{
    CommandDailyStatRow, CommandDailyStatsReport, CommandUsageAggregate, HostMetricsSummary,
    METRIC_ERRORS, METRIC_MSG_RECEIVED, METRIC_MSG_SENT, METRIC_SKIPPED, METRIC_WARNINGS,
    beijing_date_str, beijing_today_str,
};
pub use ops_tickets::{
    DEFAULT_OAUTH_UI_TICKET_TTL_SECS, MAX_OAUTH_UI_TICKET_TTL_SECS, MIN_OAUTH_UI_TICKET_TTL_SECS,
    OauthUiTicketConsumeOutcome, is_valid_oauth_ui_ticket_format,
};
pub use ops_v7::{BanRecord, CommandRateLimitRecord};
pub use ops_verify::{GithubVerifyRepoEntry, GithubVerifyStateRow, VerifyCodeConfirmOutcome};

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use rusqlite::{Connection, OpenFlags};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use crate::error::CoreError;

const DEFAULT_READ_POOL_SIZE: usize = 4;
const WRITE_CHANNEL_CAPACITY: usize = 256;

type WriteTask = Box<dyn FnOnce(&mut Connection) + Send + 'static>;

struct ReadPool {
    path: PathBuf,
    conns: Mutex<Vec<Connection>>,
    semaphore: Arc<Semaphore>,
}

impl ReadPool {
    fn open(path: PathBuf, pool_size: usize) -> Result<Self, CoreError> {
        let count = pool_size.max(1);
        let mut conns = Vec::with_capacity(count);
        for _ in 0..count {
            conns.push(open_readonly_conn(&path)?);
        }
        Ok(Self {
            path,
            conns: Mutex::new(conns),
            semaphore: Arc::new(Semaphore::new(count)),
        })
    }

    async fn acquire(self: &Arc<Self>) -> Result<PooledReader, CoreError> {
        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| CoreError::ChannelClosed)?;
        let maybe_conn = {
            let mut guard = self
                .conns
                .lock()
                .map_err(|_| CoreError::Store("read pool mutex poisoned".to_owned()))?;
            guard.pop()
        };
        let conn = match maybe_conn {
            Some(c) => c,
            None => open_readonly_conn(&self.path)?,
        };
        Ok(PooledReader {
            pool: Arc::clone(self),
            conn: Some(conn),
            _permit: permit,
        })
    }
}

struct PooledReader {
    pool: Arc<ReadPool>,
    conn: Option<Connection>,
    _permit: OwnedSemaphorePermit,
}

impl Drop for PooledReader {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            if let Ok(mut guard) = self.pool.conns.lock() {
                guard.push(conn);
            }
        }
    }
}

fn open_readonly_conn(path: &Path) -> Result<Connection, CoreError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).map_err(|err| {
        CoreError::Store(format!(
            "failed to open read-only SQLite `{}`: {err}",
            path.display()
        ))
    })?;
    schema::configure_reader(&conn)?;
    Ok(conn)
}

struct StoreInner {
    db_path: PathBuf,
    write_tx: mpsc::Sender<WriteTask>,
    read_pool: Arc<ReadPool>,
}

/// 线程安全、可廉价 `Clone` 的异步 SQLite WAL 存储句柄。
#[derive(Clone)]
pub struct HostStore {
    inner: Arc<StoreInner>,
}

impl fmt::Debug for HostStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostStore")
            .field("db_path", &self.inner.db_path)
            .finish()
    }
}

impl HostStore {
    /// 打开（并在必要时创建及迁移）指定路径的 WAL SQLite 数据库（默认 4 条只读连接）。
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        Self::open_with_pool_size(path, DEFAULT_READ_POOL_SIZE)
    }

    /// 打开 WAL SQLite 数据库并自定义只读连接池大小。
    pub fn open_with_pool_size(
        path: impl AsRef<Path>,
        read_pool_size: usize,
    ) -> Result<Self, CoreError> {
        let db_path = path.as_ref().to_path_buf();
        if let Some(parent) = db_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }

        let writer_flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut writer_conn =
            Connection::open_with_flags(&db_path, writer_flags).map_err(|err| {
                CoreError::Store(format!(
                    "failed to open writer SQLite `{}`: {err}",
                    db_path.display()
                ))
            })?;
        schema::configure_and_migrate_writer(&mut writer_conn)?;

        let read_pool = Arc::new(ReadPool::open(db_path.clone(), read_pool_size)?);
        let (write_tx, mut write_rx) = mpsc::channel::<WriteTask>(WRITE_CHANNEL_CAPACITY);

        thread::Builder::new()
            .name("hx-qqbot-sqlite-writer".to_owned())
            .spawn(move || {
                while let Some(task) = write_rx.blocking_recv() {
                    task(&mut writer_conn);
                }
            })
            .map_err(|err| {
                CoreError::Store(format!("failed to spawn sqlite writer thread: {err}"))
            })?;

        Ok(Self {
            inner: Arc::new(StoreInner {
                db_path,
                write_tx,
                read_pool,
            }),
        })
    }

    /// 返回当前数据库文件路径。
    #[must_use]
    pub fn db_path(&self) -> &Path {
        &self.inner.db_path
    }

    /// 将写闭包提交至独占写线程并通过 `oneshot` 异步等待结果。
    pub(crate) async fn write<T, F>(&self, f: F) -> Result<T, CoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, CoreError> + Send + 'static,
    {
        let (reply_tx, reply_rx) = oneshot::channel();
        let task: WriteTask = Box::new(move |conn| {
            let _ = reply_tx.send(f(conn));
        });
        self.inner
            .write_tx
            .send(task)
            .await
            .map_err(|_| CoreError::ChannelClosed)?;
        reply_rx.await.map_err(|_| CoreError::ChannelClosed)?
    }

    /// 非阻塞提交一个“发后即忘”写闭包至独占写线程（写队列满或通道关闭时静默丢弃并返回 `false`）。
    ///
    /// 仅供非关键遥测/监控增量在低延迟热路径调用，绝不阻塞调用方或制造反压。
    pub(crate) fn try_write_fire_and_forget<F>(&self, f: F) -> bool
    where
        F: FnOnce(&mut Connection) + Send + 'static,
    {
        let task: WriteTask = Box::new(f);
        self.inner.write_tx.try_send(task).is_ok()
    }

    /// 从独立只读连接池借用连接并在 `spawn_blocking` 中执行只读查询。
    pub(crate) async fn read<T, F>(&self, f: F) -> Result<T, CoreError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, CoreError> + Send + 'static,
    {
        let reader = self.inner.read_pool.acquire().await?;
        tokio::task::spawn_blocking(move || {
            let conn = reader
                .conn
                .as_ref()
                .ok_or_else(|| CoreError::Store("missing pooled reader connection".to_owned()))?;
            f(conn)
        })
        .await
        .map_err(|err| CoreError::Store(format!("sqlite reader task join failed: {err}")))?
    }
}

pub(crate) fn map_sql_err(context: &str, err: rusqlite::Error) -> CoreError {
    CoreError::Store(format!("{context}: {err}"))
}
