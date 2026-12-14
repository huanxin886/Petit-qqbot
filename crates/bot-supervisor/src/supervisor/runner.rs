//! Sidecar 子进程 actor 监控循环、指数退避重启熔断与有界日志流收集器。

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bot_rpc_schema::{PluginManifest, RestartMode};
use chrono::Utc;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

use super::{DiscoveredPlugin, PluginState, StopSignal, Supervisor, SupervisorConfig};
use crate::error::SupervisorError;
use crate::log_ring::{
    LogEntry, LogRateLimiter, LogRingBuffer, LogStream, MAX_LOG_LINE_BYTES, truncate_utf8_bytes,
};
use crate::process::{build_sanitized_env, generate_session_token, kill_process_tree};

impl Supervisor {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_plugin_loop(
        self,
        plugin_dir: PathBuf,
        manifest: PluginManifest,
        data_dir: PathBuf,
        tmp_dir: PathBuf,
        logs: Arc<Mutex<LogRingBuffer>>,
        generation: u64,
        stopped_notify: Arc<Notify>,
        mut child: tokio::process::Child,
        mut stop_rx: oneshot::Receiver<StopSignal>,
    ) {
        let plugin_id = manifest.id.clone();

        loop {
            let stdout_task = child.stdout.take().map(|out| {
                spawn_log_collector(
                    plugin_id.clone(),
                    LogStream::Stdout,
                    out,
                    Arc::clone(&logs),
                    self.config.log_burst,
                    self.config.log_rate_per_sec,
                )
            });
            let stderr_task = child.stderr.take().map(|err| {
                spawn_log_collector(
                    plugin_id.clone(),
                    LogStream::Stderr,
                    err,
                    Arc::clone(&logs),
                    self.config.log_burst,
                    self.config.log_rate_per_sec,
                )
            });

            let exit_status = tokio::select! {
                res = child.wait() => EitherExit::Exited(res),
                sig = &mut stop_rx => EitherExit::Stop(sig.ok()),
            };

            match exit_status {
                EitherExit::Stop(sig) => {
                    let (reason, grace_ms) = sig.map_or_else(
                        || ("shutdown".to_owned(), self.config.default_grace_period_ms),
                        |s| (s.reason, s.grace_ms),
                    );
                    if let Some(hook) = &self.config.shutdown_hook {
                        let hook_fut = hook(plugin_id.clone(), reason, grace_ms);
                        let _ = tokio::time::timeout(
                            Duration::from_millis(grace_ms.min(2_000)),
                            hook_fut,
                        )
                        .await;
                    }
                    let waited =
                        tokio::time::timeout(Duration::from_millis(grace_ms), child.wait()).await;
                    if waited.is_err() {
                        kill_process_tree(&mut child).await;
                    }
                    join_log_tasks(stdout_task, stderr_task).await;
                    self.finalize_slot(&plugin_id, generation, PluginState::Stopped, None, None);
                    break;
                }
                EitherExit::Exited(res) => {
                    join_log_tasks(stdout_task, stderr_task).await;

                    let (success, code, err_msg) = match res {
                        Ok(status) => {
                            let ok = status.success();
                            let code = status.code();
                            let msg = if ok {
                                None
                            } else {
                                Some(format!("exited with status {status}"))
                            };
                            (ok, code, msg)
                        }
                        Err(err) => (false, None, Some(format!("wait error: {err}"))),
                    };

                    let should_restart = match manifest.restart.mode {
                        RestartMode::Never => false,
                        RestartMode::OnFailure => !success,
                        RestartMode::Always => true,
                    };

                    if !should_restart {
                        let final_state = if success {
                            PluginState::Stopped
                        } else {
                            PluginState::Failed
                        };
                        self.finalize_slot(&plugin_id, generation, final_state, code, err_msg);
                        break;
                    }

                    let backoff_ms = {
                        let mut slots = self
                            .slots
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let Some(slot) = slots.get_mut(&plugin_id) else {
                            break;
                        };
                        if slot.generation != generation {
                            break;
                        }
                        slot.pid = None;
                        slot.session_token = None;
                        slot.last_exit_code = code;
                        slot.last_error.clone_from(&err_msg);
                        slot.consecutive_failures = slot.consecutive_failures.saturating_add(1);

                        if slot.consecutive_failures > manifest.restart.max_retries {
                            slot.state = PluginState::Failed;
                            slot.last_error = Some(format!(
                                "circuit breaker tripped after {} consecutive exits (max_retries={})",
                                slot.consecutive_failures, manifest.restart.max_retries
                            ));
                            slot.stop_tx = None;
                            tracing::error!(
                                plugin_id = %plugin_id,
                                failures = slot.consecutive_failures,
                                "sidecar restart circuit breaker tripped"
                            );
                            None
                        } else {
                            let delay = compute_backoff_ms(
                                manifest.restart.initial_backoff_ms,
                                manifest.restart.max_backoff_ms,
                                slot.consecutive_failures,
                            );
                            slot.state = PluginState::Backoff;
                            tracing::warn!(
                                plugin_id = %plugin_id,
                                attempt = slot.consecutive_failures,
                                backoff_ms = delay,
                                exit_code = ?code,
                                "sidecar exited unexpectedly; scheduling backoff restart"
                            );
                            Some(delay)
                        }
                    };

                    let Some(delay_ms) = backoff_ms else {
                        break;
                    };

                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                        _ = &mut stop_rx => {
                            self.finalize_slot(&plugin_id, generation, PluginState::Stopped, code, None);
                            break;
                        }
                    }

                    // 每次重启强制签发全新随机 `BOT_PLUGIN_TOKEN`，吊销旧令牌。
                    let next_token = match generate_session_token() {
                        Ok(t) => t,
                        Err(err) => {
                            self.finalize_slot(
                                &plugin_id,
                                generation,
                                PluginState::Failed,
                                code,
                                Some(err.to_string()),
                            );
                            break;
                        }
                    };

                    match spawn_child_process(
                        &plugin_dir,
                        &manifest,
                        &self.config,
                        next_token.as_str(),
                        &data_dir,
                        &tmp_dir,
                    ) {
                        Ok(next_child) => {
                            let now = Utc::now();
                            let stale_generation = {
                                let mut slots = self
                                    .slots
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if let Some(slot) = slots.get_mut(&plugin_id) {
                                    if slot.generation != generation {
                                        true
                                    } else {
                                        slot.state = PluginState::Starting;
                                        slot.pid = next_child.id();
                                        slot.session_token = Some(next_token);
                                        slot.restart_count = slot.restart_count.saturating_add(1);
                                        slot.started_at = Some(now);
                                        slot.last_heartbeat_at = Some(now);
                                        false
                                    }
                                } else {
                                    true
                                }
                            };
                            if stale_generation {
                                let mut orphan = next_child;
                                kill_process_tree(&mut orphan).await;
                                break;
                            }
                            child = next_child;
                        }
                        Err(err) => {
                            self.finalize_slot(
                                &plugin_id,
                                generation,
                                PluginState::Failed,
                                code,
                                Some(err.to_string()),
                            );
                            break;
                        }
                    }
                }
            }
        }

        stopped_notify.notify_waiters();
    }

    fn finalize_slot(
        &self,
        plugin_id: &str,
        generation: u64,
        state: PluginState,
        exit_code: Option<i32>,
        error: Option<String>,
    ) {
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(plugin_id) {
            if slot.generation == generation {
                slot.state = state;
                slot.pid = None;
                slot.session_token = None;
                slot.stop_tx = None;
                slot.in_flight = None;
                if exit_code.is_some() {
                    slot.last_exit_code = exit_code;
                }
                slot.last_error = error;
            }
        }
    }
}

enum EitherExit {
    Exited(std::io::Result<std::process::ExitStatus>),
    Stop(Option<StopSignal>),
}

/// 扫描 `plugins_dir/*/plugin.toml`，校验并跳过 `enabled = false` 的插件。
pub fn discover_manifests_in(plugins_dir: &Path) -> Result<Vec<DiscoveredPlugin>, SupervisorError> {
    if !plugins_dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();

    for entry in std::fs::read_dir(plugins_dir)? {
        let entry = entry?;
        let plugin_dir = entry.path();
        if !plugin_dir.is_dir() {
            continue;
        }
        let manifest_path = plugin_dir.join("plugin.toml");
        if !manifest_path.is_file() {
            continue;
        }
        let raw = std::fs::read_to_string(&manifest_path)?;
        let manifest = PluginManifest::from_toml_str(&raw).map_err(|source| {
            SupervisorError::InvalidManifest {
                path: manifest_path.display().to_string(),
                source,
            }
        })?;
        if !seen_ids.insert(manifest.id.clone()) {
            return Err(SupervisorError::DuplicatePluginId(manifest.id));
        }
        if !manifest.enabled {
            tracing::info!(plugin_id = %manifest.id, "skipping disabled plugin manifest");
            continue;
        }
        out.push(DiscoveredPlugin {
            plugin_dir,
            manifest_path,
            manifest,
        });
    }

    out.sort_by(|a, b| a.manifest.id.cmp(&b.manifest.id));
    Ok(out)
}

/// 计算指数退避延迟：`initial * 2^(attempt - 1)`，封顶 `max`。
#[must_use]
pub fn compute_backoff_ms(initial_ms: u64, max_ms: u64, attempt: u32) -> u64 {
    let shift = attempt.saturating_sub(1).min(30);
    let factor = 1u64 << shift;
    initial_ms
        .saturating_mul(factor)
        .min(max_ms.max(initial_ms))
}

pub(super) fn spawn_child_process(
    plugin_dir: &Path,
    manifest: &PluginManifest,
    config: &SupervisorConfig,
    session_token: &str,
    abs_data_dir: &Path,
    abs_tmp_dir: &Path,
) -> Result<tokio::process::Child, SupervisorError> {
    let working_dir = match &manifest.cwd {
        Some(rel) => plugin_dir.join(rel),
        None => plugin_dir.to_path_buf(),
    };

    // 若 command 为带路径分隔符的相对路径（如 `./bin/plugin`），相对于 plugin_dir 解析。
    let resolved_cmd = resolve_command(plugin_dir, &manifest.command);

    let sanitized_env = build_sanitized_env(
        manifest,
        &config.rpc_ws_url,
        &config.media_http_url,
        session_token,
        abs_data_dir,
        abs_tmp_dir,
        |key| std::env::var_os(key),
    );

    let mut cmd = Command::new(&resolved_cmd);
    cmd.args(&manifest.args)
        .current_dir(&working_dir)
        .env_clear()
        .envs(&sanitized_env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    cmd.spawn().map_err(|source| SupervisorError::Spawn {
        plugin_id: manifest.id.clone(),
        command: manifest.command.clone(),
        source,
    })
}

fn resolve_command(plugin_dir: &Path, command: &str) -> PathBuf {
    let p = Path::new(command);
    if p.is_absolute() {
        return p.to_path_buf();
    }
    if command.contains(['/', '\\']) {
        return plugin_dir.join(p);
    }
    p.to_path_buf()
}

fn spawn_log_collector<R>(
    plugin_id: String,
    stream: LogStream,
    mut reader: R,
    ring: Arc<Mutex<LogRingBuffer>>,
    burst: u32,
    rate_per_sec: u32,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut limiter = LogRateLimiter::new(burst, rate_per_sec);
        let mut chunk = [0u8; 4096];
        // 固定上限行缓冲：即使异常子进程持续输出无换行巨量字节流，宿主内存也严格封顶 ~4 KiB。
        let mut line_buf: Vec<u8> = Vec::with_capacity(512);
        let mut overflowing = false;
        let cap_bytes = MAX_LOG_LINE_BYTES + 16;

        loop {
            let n = match reader.read(&mut chunk).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            for &b in &chunk[..n] {
                if b == b'\n' {
                    emit_collected_line(
                        &plugin_id,
                        stream,
                        &line_buf,
                        overflowing,
                        &ring,
                        &mut limiter,
                    );
                    line_buf.clear();
                    overflowing = false;
                } else if line_buf.len() < cap_bytes {
                    line_buf.push(b);
                } else {
                    overflowing = true;
                }
            }
        }

        if !line_buf.is_empty() {
            emit_collected_line(
                &plugin_id,
                stream,
                &line_buf,
                overflowing,
                &ring,
                &mut limiter,
            );
        }
    })
}

fn emit_collected_line(
    plugin_id: &str,
    stream: LogStream,
    raw_bytes: &[u8],
    already_overflowed: bool,
    ring: &Arc<Mutex<LogRingBuffer>>,
    limiter: &mut LogRateLimiter,
) {
    let Some(dropped) = limiter.try_acquire(Instant::now()) else {
        return;
    };
    if dropped > 0 {
        tracing::warn!(
            plugin_id = %plugin_id,
            stream = stream.as_str(),
            dropped_lines = dropped,
            "sidecar log output rate-limited"
        );
    }

    let lossy = String::from_utf8_lossy(raw_bytes);
    let (mut line, mut truncated) = truncate_utf8_bytes(&lossy, MAX_LOG_LINE_BYTES);
    if already_overflowed && !truncated {
        line.push_str("...[truncated]");
        truncated = true;
    }

    match stream {
        LogStream::Stdout => {
            tracing::info!(plugin_id = %plugin_id, stream = "stdout", "{line}");
        }
        LogStream::Stderr => {
            tracing::warn!(plugin_id = %plugin_id, stream = "stderr", "{line}");
        }
    }

    let mut guard = ring
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.push(LogEntry {
        ts: Utc::now(),
        stream,
        line,
        truncated,
    });
}

async fn join_log_tasks(stdout: Option<JoinHandle<()>>, stderr: Option<JoinHandle<()>>) {
    if let Some(h) = stdout {
        let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
    }
    if let Some(h) = stderr {
        let _ = tokio::time::timeout(Duration::from_secs(1), h).await;
    }
}
