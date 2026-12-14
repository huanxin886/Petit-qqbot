//! `server.oauth_ui_base_url` 配置校验与 `oauth_ui_tickets` 一次性票据存储单元测试。

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use bot_core::{
    DEFAULT_OAUTH_UI_TICKET_TTL_SECS, HostConfig, HostStore, MAX_OAUTH_UI_TICKET_TTL_SECS,
    MIN_OAUTH_UI_TICKET_TTL_SECS, OauthUiTicketConsumeOutcome, is_valid_oauth_ui_ticket_format,
    random_hex, sha256_hex,
};
use chrono::{DateTime, Utc};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let suffix = random_hex(8).expect("random hex");
        let path = std::env::temp_dir().join(format!("hx_qqbot_{prefix}_{suffix}"));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn test_server_oauth_ui_base_url_config_validation_and_env() {
    // 旧 bot.toml 缺省 oauth_ui_base_url 保持 100% 向后兼容。
    let legacy = r#"
[server]
bind_addr = "127.0.0.1:8080"
public_base_url = "https://bot.example.com"
"#;
    let cfg = HostConfig::load_from_toml_with_env(legacy, |_| None).expect("legacy config valid");
    assert_eq!(cfg.server.oauth_ui_base_url, None);

    // 去除末尾斜杠。
    let with_slash = r#"
[server]
oauth_ui_base_url = "  https://verify.example.com///  "
"#;
    let cfg = HostConfig::load_from_toml_with_env(with_slash, |_| None).expect("slash normalized");
    assert_eq!(
        cfg.server.oauth_ui_base_url.as_deref(),
        Some("https://verify.example.com")
    );

    // 空白字符串归一化为 None。
    let blank = r#"
[server]
oauth_ui_base_url = "   "
"#;
    let cfg = HostConfig::load_from_toml_with_env(blank, |_| None).expect("blank -> None");
    assert_eq!(cfg.server.oauth_ui_base_url, None);

    // 环境变量覆盖：设置与空白清空。
    let cfg_env = HostConfig::load_from_toml_with_env(legacy, |k| {
        (k == "HX_QQBOT__SERVER__OAUTH_UI_BASE_URL")
            .then(|| "https://verify.example.com/".to_owned())
    })
    .expect("env override valid");
    assert_eq!(
        cfg_env.server.oauth_ui_base_url.as_deref(),
        Some("https://verify.example.com")
    );

    let cfg_cleared = HostConfig::load_from_toml_with_env(with_slash, |k| {
        (k == "HX_QQBOT__SERVER__OAUTH_UI_BASE_URL").then(|| "   ".to_owned())
    })
    .expect("env blank clears");
    assert_eq!(cfg_cleared.server.oauth_ui_base_url, None);

    // 回环 http 放行。
    for ok_url in [
        "http://127.0.0.1:8787/",
        "http://localhost:8787",
        "http://[::1]:8787/",
    ] {
        let toml_str = format!("[server]\noauth_ui_base_url = \"{ok_url}\"\n");
        let parsed = HostConfig::load_from_toml_with_env(&toml_str, |_| None)
            .unwrap_or_else(|e| panic!("loopback url `{ok_url}` should pass: {e}"));
        assert!(parsed.server.oauth_ui_base_url.is_some());
    }

    // 非回环 http、query、fragment、userinfo 均必须拒绝。
    for bad_url in [
        "http://verify.example.com",
        "https://verify.example.com?foo=1",
        "https://verify.example.com?",
        "https://verify.example.com#hash",
        "https://verify.example.com#",
        "https://user:pass@verify.example.com",
        "javascript:alert(1)",
    ] {
        let toml_str = format!("[server]\noauth_ui_base_url = \"{bad_url}\"\n");
        let err = HostConfig::load_from_toml_with_env(&toml_str, |_| None)
            .expect_err(&format!("bad url `{bad_url}` must fail"));
        assert!(
            err.to_string().contains("oauth_ui_base_url"),
            "unexpected error for `{bad_url}`: {err}"
        );
    }
}

#[tokio::test]
async fn test_oauth_ui_ticket_hash_only_single_use_erase_and_cleanup() {
    let dir = TempDir::new("oauth_tickets");
    let db_path = dir.path().join("host.db");
    let store = HostStore::open(&db_path).expect("open store");

    let payload = r#"{"short_code":"918273","github_login":"octocat"}"#;
    let raw_ticket = store
        .create_oauth_ui_ticket("bind_short_code", payload, DEFAULT_OAUTH_UI_TICKET_TTL_SECS)
        .await
        .expect("create ticket");

    // 256-bit base64url（无 padding）固定 43 字符。
    assert_eq!(raw_ticket.len(), 43);
    assert!(is_valid_oauth_ui_ticket_format(&raw_ticket));
    let expected_hash = sha256_hex(raw_ticket.as_bytes());

    // 核验数据库仅存 SHA-256 哈希，不存明文 ticket。
    let inspect = rusqlite::Connection::open(&db_path).expect("open inspect conn");
    let stored_hash: String = inspect
        .query_row("SELECT ticket_hash FROM oauth_ui_tickets", [], |r| r.get(0))
        .expect("query hash");
    assert_eq!(stored_hash, expected_hash);
    assert_ne!(stored_hash, raw_ticket);

    for candidate in [
        db_path.clone(),
        PathBuf::from(format!("{}-wal", db_path.display())),
    ] {
        if let Ok(bytes) = std::fs::read(&candidate) {
            let lossy = String::from_utf8_lossy(&bytes);
            assert!(
                !lossy.contains(&raw_ticket),
                "raw ticket leaked in {}",
                candidate.display()
            );
        }
    }

    // 非法格式不触库直接返回 InvalidFormat。
    for invalid in [
        "",
        "short_123",
        "contains+plus_chars_123456",
        "contains/slash_chars_12345",
        "contains=pad_chars_1234567",
        " has_leading_space_1234567",
        &"a".repeat(129),
    ] {
        assert_eq!(
            store.consume_oauth_ui_ticket(invalid).await.unwrap(),
            OauthUiTicketConsumeOutcome::InvalidFormat,
            "expected InvalidFormat for `{invalid}`"
        );
    }

    // 合法格式但不存在 -> NotFound。
    assert_eq!(
        store
            .consume_oauth_ui_ticket("nonexistent_ticket_value_0123456789")
            .await
            .unwrap(),
        OauthUiTicketConsumeOutcome::NotFound
    );

    // 首次消费成功。
    let first = store.consume_oauth_ui_ticket(&raw_ticket).await.unwrap();
    match first {
        OauthUiTicketConsumeOutcome::Consumed {
            kind,
            payload_json,
            created_at,
        } => {
            assert_eq!(kind, "bind_short_code");
            assert_eq!(payload_json, payload);
            assert!(DateTime::parse_from_rfc3339(&created_at).is_ok());
        }
        other => panic!("expected Consumed, got {other:?}"),
    }

    // 消费后 DB 中 payload_json 立即擦除为 `{}`，且 consumed_at 非空。
    let (erased_payload, consumed_at): (String, Option<String>) = inspect
        .query_row(
            "SELECT payload_json, consumed_at FROM oauth_ui_tickets WHERE ticket_hash = ?1",
            [&expected_hash],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("read erased row");
    assert_eq!(erased_payload, "{}");
    assert!(consumed_at.is_some());

    // 二次消费 -> ExpiredOrUsed（410）。
    assert_eq!(
        store.consume_oauth_ui_ticket(&raw_ticket).await.unwrap(),
        OauthUiTicketConsumeOutcome::ExpiredOrUsed
    );

    // 未过期已消费占位行不应被 cleanup 删除，以保证重复刷新仍准确返回 410。
    let deleted_before_exp = store.cleanup_expired_oauth_ui_tickets().await.unwrap();
    assert_eq!(deleted_before_exp, 0);
    assert_eq!(
        store.consume_oauth_ui_ticket(&raw_ticket).await.unwrap(),
        OauthUiTicketConsumeOutcome::ExpiredOrUsed
    );

    // 构造未消费但已过期的票据 -> ExpiredOrUsed，cleanup 后删除 -> NotFound。
    let expired_ticket = store
        .create_oauth_ui_ticket("error", r#"{"code":"x"}"#, 60)
        .await
        .unwrap();
    let expired_hash = sha256_hex(expired_ticket.as_bytes());
    inspect
        .execute(
            "UPDATE oauth_ui_tickets SET expires_at = '2020-01-01T00:00:00Z' WHERE ticket_hash IN (?1, ?2)",
            [&expected_hash, &expired_hash],
        )
        .unwrap();
    assert_eq!(
        store
            .consume_oauth_ui_ticket(&expired_ticket)
            .await
            .unwrap(),
        OauthUiTicketConsumeOutcome::ExpiredOrUsed
    );
    let deleted_after_exp = store.cleanup_expired_oauth_ui_tickets().await.unwrap();
    assert_eq!(deleted_after_exp, 2);
    assert_eq!(
        store
            .consume_oauth_ui_ticket(&expired_ticket)
            .await
            .unwrap(),
        OauthUiTicketConsumeOutcome::NotFound
    );

    // TTL 钳位验证（1 -> 10s，9999 -> 300s）。
    let t_min = store
        .create_oauth_ui_ticket("error", "{}", 1)
        .await
        .unwrap();
    let t_max = store
        .create_oauth_ui_ticket("error", "{}", 9999)
        .await
        .unwrap();
    for (tk, expected_ttl) in [
        (t_min, MIN_OAUTH_UI_TICKET_TTL_SECS),
        (t_max, MAX_OAUTH_UI_TICKET_TTL_SECS),
    ] {
        let h = sha256_hex(tk.as_bytes());
        let (created_s, expires_s): (String, String) = inspect
            .query_row(
                "SELECT created_at, expires_at FROM oauth_ui_tickets WHERE ticket_hash = ?1",
                [&h],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let c = DateTime::parse_from_rfc3339(&created_s)
            .unwrap()
            .with_timezone(&Utc);
        let e = DateTime::parse_from_rfc3339(&expires_s)
            .unwrap()
            .with_timezone(&Utc);
        assert_eq!((e - c).num_seconds(), i64::try_from(expected_ttl).unwrap());
    }
}

#[tokio::test]
async fn test_oauth_ui_ticket_concurrent_consume_atomicity() {
    let dir = TempDir::new("oauth_tickets_race");
    let store = HostStore::open(dir.path().join("host.db")).expect("open store");
    let raw_ticket = store
        .create_oauth_ui_ticket("verify_pass", r#"{"passed":true}"#, 60)
        .await
        .unwrap();

    let mut handles = Vec::new();
    for _ in 0..16 {
        let st = store.clone();
        let tk = raw_ticket.clone();
        handles.push(tokio::spawn(async move {
            st.consume_oauth_ui_ticket(&tk).await.unwrap()
        }));
    }

    let mut consumed = 0usize;
    let mut expired_or_used = 0usize;
    for h in handles {
        match h.await.unwrap() {
            OauthUiTicketConsumeOutcome::Consumed { .. } => consumed += 1,
            OauthUiTicketConsumeOutcome::ExpiredOrUsed => expired_or_used += 1,
            other => panic!("unexpected outcome in race test: {other:?}"),
        }
    }
    assert_eq!(consumed, 1, "exactly one caller must consume the ticket");
    assert_eq!(expired_or_used, 15);
}
