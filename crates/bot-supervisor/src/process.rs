//! 子进程最小环境变量构造（`env_clear`）、一次性随机令牌生成与跨平台进程树回收（零 `unsafe`）。

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;
use std::process::Stdio;

use bot_rpc_schema::{PluginManifest, env_keys};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::process::Child;
use zeroize::Zeroizing;

use crate::error::SupervisorError;

/// Windows 上 `env_clear()` 后必须保留的最小系统变量清单。
///
/// 原因：Windows 进程调用 `WSAStartup` / `WinSock` / Python 运行时 / TLS 系统证书时依赖
/// `SYSTEMROOT` 定位 `mswsock.dll` 等核心系统 DLL，缺失会直接报错 OS error `10106`
/// (`WSAEPROVIDERFAILEDINIT`)；`PATHEXT` 用于可执行扩展名解析；`TEMP`/`TMP` 用于运行时临时目录。
/// 这些变量不含业务密钥，且仅在 `env_allowlist` 未显式透传时自动补齐。
#[cfg(windows)]
const WINDOWS_MINIMAL_SYSTEM_ENVS: &[&str] = &["SYSTEMROOT", "PATHEXT", "TEMP", "TMP"];

/// Unix/Linux 平台在 `env_clear()` 后若宿主未设置 `PATH` 时的默认可执行搜索路径。
///
/// 原因：Linux 上 Rust `Command::env_clear()` 且未设置 `PATH` 时，glibc 仅按 `_CS_PATH`
///（如 Debian `bookworm-slim` 为 `/bin:/usr/bin`）解析裸命令，不含 `/usr/local/bin` 与
/// 容器虚拟环境 `/opt/venv/bin`，会导致 `hx-plugin-github` / `python` 启动报 `ENOENT`。
#[cfg(unix)]
const UNIX_FALLBACK_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// 为插件实例生成一次性 32 字节 CSPRNG Bearer 令牌（`hxpt_<64 hex>`），绝不落盘。
pub fn generate_session_token() -> Result<Zeroizing<String>, SupervisorError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(raw.as_mut())
        .map_err(|err| SupervisorError::TokenGeneration(err.to_string()))?;
    Ok(Zeroizing::new(format!(
        "hxpt_{}",
        hex::encode(raw.as_ref())
    )))
}

/// 常量时间比对会话令牌（经 SHA-256 归一长度，避免变长字符串时序侧信道）。
#[must_use]
pub fn constant_time_token_eq(expected: &str, candidate: &str) -> bool {
    let ea = Sha256::digest(expected.as_bytes());
    let ca = Sha256::digest(candidate.as_bytes());
    bool::from(ea.as_slice().ct_eq(ca.as_slice())) && expected.len() == candidate.len()
}

/// 构造 `env_clear()` 后注入给 Sidecar 子进程的严格最小环境变量映射。
///
/// 顺序与优先级：
/// 1. `manifest.env_allowlist` 中显式允许且宿主存在的环境变量（跳过保留的 `BOT_*` 6 键防覆盖）。
/// 2. 跨平台保留宿主 `PATH`（若 allowlist 未覆写；Unix 缺失时回退 `/usr/local/bin:/usr/bin:/bin`），
///    Windows 额外补齐最小系统运行变量（`SYSTEMROOT` / `PATHEXT` / `TEMP` / `TMP`）。
/// 3. 宿主固定注入的 6 个 `BOT_*` 变量（最高优先级，绝不允许被 `env_allowlist` 伪造）。
pub fn build_sanitized_env<F>(
    manifest: &PluginManifest,
    rpc_ws_url: &str,
    media_http_url: &str,
    session_token: &str,
    data_dir: &Path,
    tmp_dir: &Path,
    host_env_get: F,
) -> BTreeMap<String, OsString>
where
    F: Fn(&str) -> Option<OsString>,
{
    let mut env = BTreeMap::new();

    // 1. 仅透传 plugin.toml 中 env_allowlist 显式声明的宿主变量
    for name in &manifest.env_allowlist {
        if is_reserved_bot_env(name) {
            continue;
        }
        if let Some(val) = host_env_get(name) {
            env.insert(name.clone(), val);
        }
    }

    // 2. 跨平台透传宿主 `PATH`（防 Linux/Docker `env_clear()` 后找不到 `/usr/local/bin` 或 venv 下运行时）
    let has_path = env.keys().any(|k| k.eq_ignore_ascii_case("PATH"));
    if !has_path {
        if let Some(val) = host_env_get("PATH").filter(|v| !v.is_empty()) {
            env.insert("PATH".to_owned(), val);
        } else {
            #[cfg(unix)]
            env.insert("PATH".to_owned(), OsString::from(UNIX_FALLBACK_PATH));
        }
    }

    // 2b. Windows 最小系统运行环境补齐（避免 WinSock 10106 与 Python 启动崩溃）
    #[cfg(windows)]
    {
        for &sys_key in WINDOWS_MINIMAL_SYSTEM_ENVS {
            let already_set = env.keys().any(|k| k.eq_ignore_ascii_case(sys_key));
            if !already_set {
                if let Some(val) = host_env_get(sys_key) {
                    env.insert(sys_key.to_owned(), val);
                } else if sys_key == "TEMP" || sys_key == "TMP" {
                    env.insert(sys_key.to_owned(), tmp_dir.as_os_str().to_os_string());
                }
            }
        }
    }

    // 3. 强制注入 6 个宿主权威 `BOT_*` 环境变量（覆盖任何大小写重名项）
    let bot_pairs: [(&str, OsString); 6] = [
        (env_keys::BOT_PLUGIN_ID, OsString::from(&manifest.id)),
        (env_keys::BOT_RPC_WS_URL, OsString::from(rpc_ws_url)),
        (env_keys::BOT_MEDIA_HTTP_URL, OsString::from(media_http_url)),
        (env_keys::BOT_PLUGIN_TOKEN, OsString::from(session_token)),
        (
            env_keys::BOT_PLUGIN_DATA_DIR,
            data_dir.as_os_str().to_os_string(),
        ),
        (
            env_keys::BOT_PLUGIN_TMP_DIR,
            tmp_dir.as_os_str().to_os_string(),
        ),
    ];
    for (k, v) in bot_pairs {
        env.insert(k.to_owned(), v);
    }

    env
}

fn is_reserved_bot_env(name: &str) -> bool {
    const RESERVED: &[&str] = &[
        env_keys::BOT_PLUGIN_ID,
        env_keys::BOT_RPC_WS_URL,
        env_keys::BOT_MEDIA_HTTP_URL,
        env_keys::BOT_PLUGIN_TOKEN,
        env_keys::BOT_PLUGIN_DATA_DIR,
        env_keys::BOT_PLUGIN_TMP_DIR,
    ];
    RESERVED.iter().any(|&r| r.eq_ignore_ascii_case(name))
}

/// 跨平台强制回收子进程及其衍生进程树（零 `unsafe`）。
///
/// - Windows：先通过 `taskkill /PID <pid> /T /F` 清理整个子进程树（防止 Python/uv/node 留下孤儿进程），
///   再兜底调用 `child.kill().await` 并等待句柄收割。
/// - Unix：配合 `Command::kill_on_drop(true)` 调用 `child.kill().await` 结束并收割子进程。
pub async fn kill_process_tree(child: &mut Child) {
    #[cfg(windows)]
    if let Some(pid) = child.id() {
        let _ = tokio::process::Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
    }

    let _ = child.kill().await;
    let _ = child.wait().await;
}
