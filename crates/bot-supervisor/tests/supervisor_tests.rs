//! `bot-supervisor` 单元测试：清单扫描、`env_clear` 隔离、日志截断/限流、退避重启熔断与优雅停机。

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use bot_rpc_schema::{PluginLimits, PluginManifest, RestartMode, RestartPolicy, env_keys};
use bot_supervisor::{
    LogRateLimiter, MAX_LOG_LINE_BYTES, PluginState, Supervisor, SupervisorConfig,
    build_sanitized_env, compute_backoff_ms, discover_manifests_in, truncate_utf8_bytes,
};
use chrono::Utc;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        getrandom::getrandom(&mut rnd).expect("rnd");
        let path = std::env::temp_dir().join(format!("hx-sup-{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn shell_command(script: &str) -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        let system_root = std::env::var("SYSTEMROOT").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let cmd_exe = format!(r"{system_root}\System32\cmd.exe");
        (cmd_exe, vec!["/C".to_owned(), script.to_owned()])
    }
    #[cfg(not(windows))]
    {
        (
            "/bin/sh".to_owned(),
            vec!["-c".to_owned(), script.to_owned()],
        )
    }
}

fn base_manifest(id: &str, command: String, args: Vec<String>) -> PluginManifest {
    PluginManifest {
        id: id.to_owned(),
        name: format!("Plugin {id}"),
        version: "0.1.0".to_owned(),
        description: String::new(),
        command,
        args,
        cwd: None,
        enabled: true,
        capabilities: vec![],
        bot_filter: vec![],
        env_allowlist: vec![],
        http_mount: None,
        restart: RestartPolicy {
            mode: RestartMode::Never,
            max_retries: 2,
            initial_backoff_ms: 40,
            max_backoff_ms: 200,
        },
        limits: PluginLimits::default(),
    }
}

#[test]
fn env_clear_sanitizer_blocks_secrets_and_reserved_overrides() {
    let mut manifest = base_manifest("demo", "echo".to_owned(), vec![]);
    manifest.env_allowlist = vec![
        "ALLOWED_VAR".to_owned(),
        // 试图通过 allowlist 覆盖宿主注入的 BOT_PLUGIN_TOKEN 必须被忽略
        env_keys::BOT_PLUGIN_TOKEN.to_owned(),
    ];

    let mut host_env: HashMap<&str, OsString> = HashMap::new();
    host_env.insert("ALLOWED_VAR", OsString::from("visible_ok"));
    host_env.insert("HOST_MASTER_KEY", OsString::from("MUST_NEVER_LEAK"));
    host_env.insert(
        env_keys::BOT_PLUGIN_TOKEN,
        OsString::from("FAKE_SPOOFED_TOKEN"),
    );
    #[cfg(windows)]
    {
        host_env.insert("SYSTEMROOT", OsString::from(r"C:\Windows"));
        host_env.insert("PATHEXT", OsString::from(".COM;.EXE;.BAT"));
        host_env.insert("TEMP", OsString::from(r"C:\Temp"));
    }

    let env = build_sanitized_env(
        &manifest,
        "ws://127.0.0.1:18790/internal/rpc",
        "http://127.0.0.1:18790/internal/media",
        "hxpt_real_token",
        PathBuf::from("/data/demo").as_path(),
        PathBuf::from("/data/demo/tmp").as_path(),
        |k| host_env.get(k).cloned(),
    );

    assert_eq!(env.get("ALLOWED_VAR").unwrap(), "visible_ok");
    assert!(!env.contains_key("HOST_MASTER_KEY"));
    assert_eq!(env.get(env_keys::BOT_PLUGIN_ID).unwrap(), "demo");
    assert_eq!(
        env.get(env_keys::BOT_PLUGIN_TOKEN).unwrap(),
        "hxpt_real_token"
    );
    assert_eq!(
        env.get(env_keys::BOT_RPC_WS_URL).unwrap(),
        "ws://127.0.0.1:18790/internal/rpc"
    );
    assert_eq!(
        env.get(env_keys::BOT_MEDIA_HTTP_URL).unwrap(),
        "http://127.0.0.1:18790/internal/media"
    );
    #[cfg(windows)]
    {
        assert_eq!(env.get("SYSTEMROOT").unwrap(), r"C:\Windows");
        assert!(env.contains_key("PATHEXT"));
        assert!(env.contains_key("TEMP"));
        assert!(env.contains_key("TMP"));
    }
}

#[test]
fn discover_skips_disabled_and_rejects_duplicates() {
    let dir = TempDir::new("discover");
    let p1 = dir.path.join("alpha");
    let p2 = dir.path.join("beta");
    std::fs::create_dir_all(&p1).unwrap();
    std::fs::create_dir_all(&p2).unwrap();
    std::fs::write(
        p1.join("plugin.toml"),
        "id = \"alpha\"\nname = \"Alpha\"\nversion = \"0.1.0\"\ncommand = \"echo\"\nenabled = true\n",
    )
    .unwrap();
    std::fs::write(
        p2.join("plugin.toml"),
        "id = \"beta\"\nname = \"Beta\"\nversion = \"0.1.0\"\ncommand = \"echo\"\nenabled = false\n",
    )
    .unwrap();

    let found = discover_manifests_in(&dir.path).expect("discover");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].manifest.id, "alpha");

    // 重复 id 必须报错
    let p3 = dir.path.join("alpha_copy");
    std::fs::create_dir_all(&p3).unwrap();
    std::fs::write(
        p3.join("plugin.toml"),
        "id = \"alpha\"\nname = \"Dup\"\nversion = \"0.1.0\"\ncommand = \"echo\"\n",
    )
    .unwrap();
    assert!(discover_manifests_in(&dir.path).is_err());
}

#[test]
fn log_truncation_is_utf8_safe_and_backoff_clamps() {
    // 2000 个中文字符（每个 3 字节 = 6000B > 4096B）
    let big = "中".repeat(2000);
    let (out, truncated) = truncate_utf8_bytes(&big, MAX_LOG_LINE_BYTES);
    assert!(truncated);
    assert!(out.ends_with("...[truncated]"));

    let mut limiter = LogRateLimiter::new(2, 1);
    let t0 = Instant::now();
    assert_eq!(limiter.try_acquire(t0), Some(0));
    assert_eq!(limiter.try_acquire(t0), Some(0));
    assert_eq!(limiter.try_acquire(t0), None);
    assert_eq!(limiter.try_acquire(t0 + Duration::from_secs(2)), Some(1));

    assert_eq!(compute_backoff_ms(100, 500, 1), 100);
    assert_eq!(compute_backoff_ms(100, 500, 2), 200);
    assert_eq!(compute_backoff_ms(100, 500, 3), 400);
    assert_eq!(compute_backoff_ms(100, 500, 4), 500);
}

#[tokio::test]
async fn supervisor_spawns_isolated_child_restarts_with_breaker_and_stops_cleanly() {
    let dir = TempDir::new("spawn");
    let plugins_dir = dir.path.join("plugins");
    let data_dir = dir.path.join("data/plugins");
    let demo_dir = plugins_dir.join("oneshot");
    std::fs::create_dir_all(&demo_dir).unwrap();

    let hook_called = Arc::new(AtomicBool::new(false));
    let hook_flag = Arc::clone(&hook_called);

    let mut cfg = SupervisorConfig::new(
        &plugins_dir,
        &data_dir,
        "ws://127.0.0.1:18790/internal/rpc",
        "http://127.0.0.1:18790/internal/media",
    )
    .with_shutdown_hook(Arc::new(move |_id, _reason, _grace| {
        let f = Arc::clone(&hook_flag);
        Box::pin(async move {
            f.store(true, Ordering::SeqCst);
        })
    }));
    cfg.default_grace_period_ms = 200;

    let sup = Supervisor::new(cfg);

    // 1. 短命子进程输出 BOT_PLUGIN_ID，验证 env 注入、目录创建与日志收集
    #[cfg(windows)]
    let (cmd, args) = shell_command("echo ID=%BOT_PLUGIN_ID% CARGO_LEAK=%CARGO_PKG_NAME%");
    #[cfg(not(windows))]
    let (cmd, args) = shell_command("echo ID=$BOT_PLUGIN_ID CARGO_LEAK=$CARGO_PKG_NAME");

    let oneshot_manifest = base_manifest("oneshot", cmd, args);
    sup.register_plugin(&demo_dir, oneshot_manifest).unwrap();
    sup.start_plugin("oneshot").await.expect("start oneshot");

    // 等待子进程退出
    for _ in 0..60 {
        if sup.plugin_status("oneshot").unwrap().state == PluginState::Stopped {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        sup.plugin_status("oneshot").unwrap().state,
        PluginState::Stopped
    );
    assert!(data_dir.join("oneshot/tmp").is_dir());

    let logs = sup.recent_logs("oneshot", 10);
    let combined = logs
        .iter()
        .map(|l| l.line.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        combined.contains("ID=oneshot"),
        "unexpected logs: {combined}"
    );
    assert!(
        !combined.contains("bot-supervisor"),
        "host env leaked into child: {combined}"
    );

    // 2. 崩溃子进程触发退避重启并在 max_retries=2 后熔断为 Failed
    let crash_dir = plugins_dir.join("crasher");
    std::fs::create_dir_all(&crash_dir).unwrap();
    let (crash_cmd, crash_args) = shell_command("exit 1");
    let mut crash_manifest = base_manifest("crasher", crash_cmd, crash_args);
    crash_manifest.restart = RestartPolicy {
        mode: RestartMode::OnFailure,
        max_retries: 2,
        initial_backoff_ms: 30,
        max_backoff_ms: 80,
    };
    sup.register_plugin(&crash_dir, crash_manifest).unwrap();
    sup.start_plugin("crasher").await.expect("start crasher");

    for _ in 0..100 {
        if sup.plugin_status("crasher").unwrap().state == PluginState::Failed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let crash_status = sup.plugin_status("crasher").unwrap();
    assert_eq!(crash_status.state, PluginState::Failed);
    assert_eq!(crash_status.restart_count, 2);

    // 3. 常驻子进程验证心跳、令牌校验失败与优雅停机 + 进程树清理
    let sleeper_dir = plugins_dir.join("sleeper");
    std::fs::create_dir_all(&sleeper_dir).unwrap();
    #[cfg(windows)]
    let (sleep_cmd, sleep_args) = shell_command(
        r"echo TOK=%BOT_PLUGIN_TOKEN%& %SYSTEMROOT%\System32\ping.exe -n 20 127.0.0.1 >nul",
    );
    #[cfg(not(windows))]
    let (sleep_cmd, sleep_args) = shell_command("echo TOK=$BOT_PLUGIN_TOKEN; sleep 20");
    let mut sleeper_manifest = base_manifest("sleeper", sleep_cmd, sleep_args);
    sleeper_manifest.limits.heartbeat_interval_ms = 500;
    sleeper_manifest.limits.heartbeat_timeout_ms = 1_000;
    sup.register_plugin(&sleeper_dir, sleeper_manifest).unwrap();
    sup.start_plugin("sleeper").await.expect("start sleeper");

    let mut observed_token = None;
    for _ in 0..60 {
        for entry in sup.recent_logs("sleeper", 10) {
            if let Some(tok) = entry.line.trim().strip_prefix("TOK=") {
                if tok.starts_with("hxpt_") {
                    observed_token = Some(tok.to_owned());
                    break;
                }
            }
        }
        if observed_token.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let tok = observed_token.expect("sleeper printed session token");
    assert!(sup.verify_session_token("sleeper", &tok));
    assert!(!sup.verify_session_token("sleeper", "hxpt_wrong_token"));
    sup.mark_running("sleeper");
    assert_eq!(
        sup.plugin_status("sleeper").unwrap().state,
        PluginState::Running
    );

    // 验证未来时间心跳超时检出
    let future = Utc::now() + chrono::Duration::seconds(10);
    assert!(
        sup.stale_heartbeat_plugins(future)
            .contains(&"sleeper".to_owned())
    );

    // 优雅停机后吊销令牌并触发 shutdown_hook
    tokio::time::timeout(
        Duration::from_secs(10),
        sup.stop_plugin("sleeper", "test_done"),
    )
    .await
    .expect("stop_plugin finishes")
    .expect("stop_plugin ok");

    assert!(hook_called.load(Ordering::SeqCst));
    assert_eq!(
        sup.plugin_status("sleeper").unwrap().state,
        PluginState::Stopped
    );
    assert!(!sup.verify_session_token("sleeper", &tok));
}

#[tokio::test]
async fn env_preserves_path_start_failure_rolls_back_and_register_resets_breaker() {
    // 1. 跨平台保留宿主 PATH，且不泄露其他敏感变量
    let manifest = base_manifest("path_demo", "hx-plugin-github".to_owned(), vec![]);
    let mut host_env: HashMap<&str, OsString> = HashMap::new();
    host_env.insert(
        "PATH",
        OsString::from("/opt/venv/bin:/usr/local/bin:/usr/bin"),
    );
    host_env.insert("TOP_SECRET", OsString::from("never_leak"));
    let sanitized = build_sanitized_env(
        &manifest,
        "ws://127.0.0.1:1/internal/rpc",
        "http://127.0.0.1:1/internal/media",
        "hxpt_tok",
        &PathBuf::from("data"),
        &PathBuf::from("tmp"),
        |k| host_env.get(k).cloned(),
    );
    assert_eq!(
        sanitized.get("PATH").and_then(|v| v.to_str()),
        Some("/opt/venv/bin:/usr/local/bin:/usr/bin")
    );
    assert!(!sanitized.contains_key("TOP_SECRET"));

    // 2. 启动阶段建目录失败（data root 指向普通文件）必须回滚 Starting -> Failed
    let dir = TempDir::new("rollback");
    let blocking_file = dir.path.join("not_a_dir");
    std::fs::write(&blocking_file, b"file").unwrap();
    let cfg = SupervisorConfig::new(
        dir.path.join("plugins"),
        &blocking_file,
        "ws://127.0.0.1:1/internal/rpc",
        "http://127.0.0.1:1/internal/media",
    );
    let sup = Supervisor::new(cfg);
    let bad_manifest = base_manifest("bad_dir", "hx-plugin-github".to_owned(), vec![]);
    sup.register_plugin(dir.path.join("plugins/bad_dir"), bad_manifest)
        .unwrap();
    assert!(sup.start_plugin("bad_dir").await.is_err());
    let st = sup.plugin_status("bad_dir").unwrap();
    assert_eq!(st.state, PluginState::Failed);
    assert!(st.last_error.is_some());

    // 3. mark_running 不清零 consecutive_failures，仅 mark_registered 清零
    let dir2 = TempDir::new("breaker_reset");
    let pdir = dir2.path.join("plugins/flaky");
    std::fs::create_dir_all(&pdir).unwrap();
    let marker = dir2.path.join("second_run.flag");
    #[cfg(windows)]
    let (cmd, args) = shell_command(&format!(
        r#"if exist "{m}" (%SYSTEMROOT%\System32\ping.exe -n 20 127.0.0.1 >nul) else (echo 1>"{m}" & exit 1)"#,
        m = marker.display()
    ));
    #[cfg(not(windows))]
    let (cmd, args) = shell_command(&format!(
        r#"if [ -f "{m}" ]; then sleep 20; else touch "{m}"; exit 1; fi"#,
        m = marker.display()
    ));
    let mut flaky = base_manifest("flaky", cmd, args);
    flaky.restart = RestartPolicy {
        mode: RestartMode::OnFailure,
        max_retries: 3,
        initial_backoff_ms: 40,
        max_backoff_ms: 100,
    };
    let mut cfg2 = SupervisorConfig::new(
        dir2.path.join("plugins"),
        dir2.path.join("data/plugins"),
        "ws://127.0.0.1:1/internal/rpc",
        "http://127.0.0.1:1/internal/media",
    );
    cfg2.default_grace_period_ms = 200;
    let sup2 = Supervisor::new(cfg2);
    sup2.register_plugin(&pdir, flaky).unwrap();
    sup2.start_plugin("flaky").await.unwrap();

    // 等第一次崩溃并重启进入第二次运行（restart_count == 1, consecutive_failures == 1）
    for _ in 0..80 {
        let s = sup2.plugin_status("flaky").unwrap();
        if s.restart_count >= 1 && s.state == PluginState::Starting {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let before = sup2.plugin_status("flaky").unwrap();
    assert_eq!(before.consecutive_failures, 1);

    sup2.mark_running("flaky");
    let after_hello = sup2.plugin_status("flaky").unwrap();
    assert_eq!(after_hello.state, PluginState::Running);
    assert_eq!(
        after_hello.consecutive_failures, 1,
        "mark_running must not reset breaker count"
    );

    sup2.mark_registered("flaky");
    let after_reg = sup2.plugin_status("flaky").unwrap();
    assert_eq!(
        after_reg.consecutive_failures, 0,
        "mark_registered must reset breaker count"
    );

    sup2.stop_plugin("flaky", "test_done").await.unwrap();
}
