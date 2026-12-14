//! `MIGRATION_V5` 持久化指标、安装用户/群聊规模统计、`SendPipeline` 埋点与 Digest 中文化测试。

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bot_core::{
    BotRuntime, HostStore, METRIC_ERRORS, METRIC_MSG_RECEIVED, METRIC_MSG_SENT, METRIC_SKIPPED,
    METRIC_WARNINGS, QuotaConfig, SendPipeline, random_hex,
};
use bot_rpc_schema::{MessageBody, QqSendParams};
use chrono::{Duration, Utc};
use qq_official_client::{QqClient, QqClientConfig};
use qq_official_types::{CardSpec, MessageTarget, RenderMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TempDir(PathBuf);
impl TempDir {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "hx_qqbot_{prefix}_{}",
            random_hex(6).expect("rand")
        ));
        std::fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[tokio::test]
async fn migration_v5_metrics_and_install_targets_lifecycle() {
    let dir = TempDir::new("v5_metrics");
    let store = HostStore::open(dir.0.join("host.db")).expect("open store");

    // 指标累加与下限防负
    store
        .increment_metric("bot_a", METRIC_MSG_RECEIVED, 5)
        .await
        .unwrap();
    store
        .increment_metric("bot_a", METRIC_MSG_SENT, 3)
        .await
        .unwrap();
    store
        .increment_metric("bot_a", METRIC_ERRORS, 1)
        .await
        .unwrap();
    store
        .increment_metric("bot_a", METRIC_SKIPPED, 2)
        .await
        .unwrap();
    store
        .increment_metric("bot_a", METRIC_WARNINGS, 4)
        .await
        .unwrap();
    store
        .increment_metric("bot_a", METRIC_MSG_RECEIVED, 2)
        .await
        .unwrap();
    store
        .increment_metric("bot_b", METRIC_MSG_RECEIVED, 10)
        .await
        .unwrap();
    store
        .increment_metric("bot_b", METRIC_ERRORS, -5)
        .await
        .unwrap();

    // 加群 / 退群 / 加好友 / 删好友 / 重加
    store
        .upsert_install_target("bot_a", "c2c", "U1", true)
        .await
        .unwrap();
    store
        .upsert_install_target("bot_a", "c2c", "U2", true)
        .await
        .unwrap();
    store
        .upsert_install_target("bot_a", "c2c", "U2", false)
        .await
        .unwrap();
    store
        .upsert_install_target("bot_a", "group", "G1", true)
        .await
        .unwrap();
    store
        .upsert_install_target("bot_a", "group", "G2", true)
        .await
        .unwrap();
    store
        .upsert_install_target("bot_a", "group", "G1", false)
        .await
        .unwrap();
    store
        .upsert_install_target("bot_a", "group", "G1", true)
        .await
        .unwrap();
    store
        .upsert_install_target("bot_b", "c2c", "U9", true)
        .await
        .unwrap();

    // 非法 target_kind 返回 Validation 错误
    assert!(
        store
            .upsert_install_target("bot_a", "invalid", "X", true)
            .await
            .is_err()
    );

    let sa = store.get_host_metrics_summary(Some("bot_a")).await.unwrap();
    assert_eq!(sa.msg_received, 7);
    assert_eq!(sa.msg_sent, 3);
    assert_eq!(sa.errors, 1);
    assert_eq!(sa.skipped, 2);
    assert_eq!(sa.warnings, 4);
    assert_eq!(sa.installed_users, 1);
    assert_eq!(sa.installed_groups, 2);

    let all = store.get_host_metrics_summary(None).await.unwrap();
    assert_eq!(all.msg_received, 17);
    assert_eq!(all.errors, 1);
    assert_eq!(all.installed_users, 2);
    assert_eq!(all.installed_groups, 2);

    // 非阻塞 try_increment_metric：空参数/零增量返回 false，有效增量通过单写者 FIFO 正常落盘
    assert!(!store.try_increment_metric("", METRIC_MSG_RECEIVED, 1));
    assert!(!store.try_increment_metric("bot_a", "", 1));
    assert!(!store.try_increment_metric("bot_a", METRIC_MSG_RECEIVED, 0));
    assert!(store.try_increment_metric("bot_a", METRIC_MSG_RECEIVED, 3));
    assert!(store.try_increment_metric("bot_a", METRIC_SKIPPED, 5));
    // 利用单写者队列 FIFO 屏障同步等待前述 fire-and-forget 写任务落盘（零 sleep）
    store
        .record_event_if_new("bot_a", "__metrics_fifo_barrier__", Utc::now().timestamp())
        .await
        .unwrap();
    let after_try = store.get_host_metrics_summary(Some("bot_a")).await.unwrap();
    assert_eq!(after_try.msg_received, 10);
    assert_eq!(after_try.skipped, 7);
}

#[tokio::test]
async fn send_pipeline_records_sent_downgrade_warning_error_and_chinese_digest() {
    let dir = TempDir::new("sender_metrics");
    let store = HostStore::open(dir.0.join("host.db")).expect("open store");

    let send_step = Arc::new(AtomicUsize::new(0));
    let step_ref = Arc::clone(&send_step);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&step_ref);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (code, body) = if first.contains("/token") {
                    (200, r#"{"access_token":"tok_m","expires_in":7200}"#)
                } else {
                    let i = st.fetch_add(1, Ordering::SeqCst);
                    if i == 0 {
                        // 首次原生 Markdown 返回不支持 -> 触发降级纯文本 + warning += 1
                        (403, r#"{"code":11290,"message":"markdown not allowed"}"#)
                    } else if i == 1 {
                        // 降级纯文本成功 -> msg_sent += 1
                        (
                            200,
                            r#"{"id":"m_plain","timestamp":"2026-12-08T00:00:00Z"}"#,
                        )
                    } else {
                        // 后续模拟上游 500 故障 -> errors += 1
                        (500, r#"{"code":50000,"message":"internal error"}"#)
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut cfg = QqClientConfig::custom("app_m", "sec_m", format!("http://{addr}"));
    cfg.token_url = format!("http://{addr}/token");
    let client = QqClient::new(cfg).unwrap();
    let bot = BotRuntime {
        id: "main".to_owned(),
        client,
        default_render_mode: RenderMode::Auto,
        markdown_template_id: None,
        template_param_mapping: Default::default(),
    };
    let pipeline = SendPipeline::new(
        store.clone(),
        QuotaConfig {
            group_monthly_limit: 1,
            ..Default::default()
        },
        vec![bot],
        None,
    );

    let card = CardSpec::builder("测试卡片").body("hello").build();
    // 1. 主动卡片发送：原生 Markdown 降级为纯文本 -> msg_sent=1, warnings=1
    let res1 = pipeline
        .send(
            "demo",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G_M"),
                body: MessageBody::Card(card.clone()),
                render_mode: RenderMode::Auto,
                reply_to_msg_id: None,
                reply_to_event_id: None,
                proactive: true,
                enqueue_on_quota_exceeded: true,
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(res1.rendered_mode, RenderMode::PlainText);

    // 2. 第 2 次主动发送超额入队 -> warnings += 1 (总 2)
    let res2 = pipeline
        .send(
            "demo",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G_M"),
                body: MessageBody::Text("over".to_owned()),
                render_mode: RenderMode::Auto,
                reply_to_msg_id: None,
                reply_to_event_id: None,
                proactive: true,
                enqueue_on_quota_exceeded: true,
                idempotency_key: None,
            },
        )
        .await
        .unwrap();
    assert!(res2.queued_to_inbox);

    // 3. 被动回复遇到上游 500 -> errors += 1
    let err3 = pipeline
        .send(
            "demo",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::group("G_M"),
                body: MessageBody::Text("fail".to_owned()),
                render_mode: RenderMode::PlainText,
                reply_to_msg_id: Some("msg_1".to_owned()),
                reply_to_event_id: None,
                proactive: false,
                enqueue_on_quota_exceeded: false,
                idempotency_key: None,
            },
        )
        .await;
    assert!(err3.is_err());

    let summary = store.get_host_metrics_summary(Some("main")).await.unwrap();
    assert_eq!(summary.msg_sent, 1);
    assert_eq!(summary.warnings, 2);
    assert_eq!(summary.errors, 1);

    // 4. Digest 摘要卡片中文化断言
    let t0 = Utc::now() - Duration::seconds(120);
    pipeline.digest_buffer().push(
        "main",
        MessageTarget::group("G_M"),
        "github",
        "PR #1 已合并",
        "ok",
        t0,
    );
    let drained = pipeline.digest_buffer().drain_ready(60, Utc::now());
    assert_eq!(drained.len(), 1);
    let (_, _, _, digest_card) = &drained[0];
    assert_eq!(digest_card.eyebrow.as_deref(), Some("github · 消息汇总"));
    assert_eq!(digest_card.badge.as_deref(), Some("1 条"));
}
