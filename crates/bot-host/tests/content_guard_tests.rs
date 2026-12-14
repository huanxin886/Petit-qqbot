//! 群聊内容守卫（外链 / 未放行卡片 / 含外链文档）端到端集成测试。
//!
//! 使用本地 Mock QQ HTTP Server 真实捕获撤回（`DELETE /v2/groups/.../messages/...`）、
//! 禁言（`POST /v2/groups/.../restrict_chat_setting`）、群脱敏提醒（`POST /v2/groups/.../messages`）
//! 与互动回调回执（`PUT /interactions/...`），验证拦截执行、白名单放行、角色豁免、
//! 被动锚点隔离、`/外链守卫` 在线热生效、企业卡片零告警与 `GET/PUT /admin/content-guard`。

#![forbid(unsafe_code)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bot_core::{
    AdminIdentity, BotConfig, ContentGuardConfig, HostConfig, RbacConfig, SecretCipher,
    SecretString, ServerConfig, StorageConfig,
};
use bot_host::builtin_help::build_help_card_for_actor;
use bot_host::content_guard::ui::{build_status_card, build_whitelist_card};
use bot_host::dispatcher::dispatch_single_event;
use bot_host::{HostRuntime, build_kastron_app};
use bot_rpc_schema::{EventEnvelope, MessageBody, PermissionLevel, QqSendParams};
use chrono::{DateTime, Utc};
use common::{TempDir, make_interaction_envelope};
use kastron::KastronServer;
use qq_official_types::events::group::{ArkData, GroupAuthor, GroupMessageEvent};
use qq_official_types::{MessageTarget, QqEvent, RenderMode};
use reqwest::Client;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

#[derive(Default, Debug)]
struct MockQqCapture {
    recalls: Vec<(String, String)>,
    mutes: Vec<(String, Value)>,
    sent_messages: Vec<(String, Value)>,
    acks: Vec<Value>,
    fail_recall: bool,
    fail_mute: bool,
}

async fn spawn_mock_qq_guard_server() -> (String, Arc<Mutex<MockQqCapture>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cap = Arc::new(Mutex::new(MockQqCapture::default()));
    let cap_bg = Arc::clone(&cap);

    tokio::spawn(async move {
        let mut seq = 0u64;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let cap_req = Arc::clone(&cap_bg);
            seq += 1;
            let req_id = seq;
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut expected_total: Option<usize> = None;
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&tmp[..n]);
                    if expected_total.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        let hdr = String::from_utf8_lossy(&raw[..pos]);
                        let cl = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        expected_total = Some(pos + 4 + cl);
                    }
                    if let Some(tot) = expected_total
                        && raw.len() >= tot
                    {
                        break;
                    }
                }

                let split = raw
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .unwrap_or(raw.len());
                let head = String::from_utf8_lossy(&raw[..split]).into_owned();
                let body_bytes = if split + 4 <= raw.len() {
                    &raw[split + 4..]
                } else {
                    &[]
                };
                let first_line = head.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let body_json: Value = serde_json::from_slice(body_bytes).unwrap_or(Value::Null);

                let (status_line, resp_body) = if path == "/token" {
                    (
                        "200 OK",
                        r#"{"access_token":"tok_cg_test","expires_in":7200}"#.to_owned(),
                    )
                } else if method == "DELETE" && path.starts_with("/v2/groups/") {
                    let segs: Vec<&str> = path.split('/').collect();
                    let fail = {
                        let mut g = cap_req.lock().unwrap();
                        if segs.len() >= 6 && segs[4] == "messages" {
                            g.recalls.push((segs[3].to_owned(), segs[5].to_owned()));
                        }
                        g.fail_recall
                    };
                    if fail {
                        ("403 Forbidden", r#"{"code":10001,"message":"no permission"}"#.to_owned())
                    } else {
                        ("200 OK", "{}".to_owned())
                    }
                } else if method == "POST" && path.ends_with("/restrict_chat_setting") {
                    let segs: Vec<&str> = path.split('/').collect();
                    let gid = segs.get(3).copied().unwrap_or("").to_owned();
                    let fail = {
                        let mut g = cap_req.lock().unwrap();
                        g.mutes.push((gid, body_json));
                        g.fail_mute
                    };
                    if fail {
                        ("403 Forbidden", r#"{"code":10001,"message":"no permission"}"#.to_owned())
                    } else {
                        ("200 OK", "{}".to_owned())
                    }
                } else if method == "POST" && path.ends_with("/messages") {
                    let segs: Vec<&str> = path.split('/').collect();
                    let gid = segs.get(3).copied().unwrap_or("").to_owned();
                    cap_req.lock().unwrap().sent_messages.push((gid, body_json));
                    (
                        "200 OK",
                        format!(r#"{{"id":"sent_{req_id}","timestamp":"2026-12-09T00:00:00Z"}}"#),
                    )
                } else if method == "PUT" && path.starts_with("/interactions/") {
                    cap_req.lock().unwrap().acks.push(body_json);
                    ("200 OK", "{}".to_owned())
                } else {
                    ("200 OK", "{}".to_owned())
                };

                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), cap)
}

async fn boot_guard_host(
    dir: &TempDir,
    qq_base: &str,
    content_guard: ContentGuardConfig,
) -> (HostRuntime, String, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = listener.local_addr().unwrap();
    let pub_base = format!("http://{pub_addr}");

    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: pub_addr.to_string(),
            public_base_url: Some(pub_base.clone()),
            admin_tokens: vec![SecretString::new("adm_cg_secret")],
            ..Default::default()
        },
        storage: StorageConfig {
            db_path: dir.path.join("host.db"),
            plugins_dir: dir.path.join("plugins"),
            plugins_data_dir: dir.path.join("data/plugins"),
            media_dir: dir.path.join("data/media"),
            ..Default::default()
        },
        bots: vec![BotConfig {
            id: "main".to_owned(),
            app_id: "10203040".to_owned(),
            app_secret: Some(SecretString::new("qq_cg_secret_123456")),
            app_secret_env: None,
            sandbox: true,
            api_base_url: Some(qq_base.to_owned()),
            token_url: Some(format!("{qq_base}/token")),
            default_render_mode: Default::default(),
            markdown_template_id: None,
            template_param_mapping: None,
            enabled: true,
        }],
        rbac: RbacConfig {
            super_admins: vec![AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "SUPER_1".to_owned(),
            }],
            admins: vec![AdminIdentity {
                bot_id: "main".to_owned(),
                openid: "ADMIN_1".to_owned(),
            }],
            ..Default::default()
        },
        content_guard,
        ..Default::default()
    };

    let key = SecretCipher::generate_key().unwrap();
    let runtime = HostRuntime::bootstrap(cfg, *key, None, None).await.unwrap();
    let app = build_kastron_app(runtime.state.clone()).unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    tokio::spawn(async move {
        let _ = KastronServer::new(listener, app)
            .drain_timeout(Duration::from_secs(1))
            .run_with_graceful_shutdown(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    (runtime, pub_base, stop_tx)
}

fn make_group_event(
    event_id: &str,
    group_id: &str,
    author: GroupAuthor,
    content: &str,
    message_type: Option<i64>,
    ark_data: Option<ArkData>,
) -> EventEnvelope {
    let ev = QqEvent::GroupMessageCreate(GroupMessageEvent {
        id: format!("msg_{event_id}"),
        content: content.to_owned(),
        timestamp: Utc::now().to_rfc3339(),
        group_openid: group_id.to_owned(),
        author,
        message_type,
        ark_data,
        ..Default::default()
    });
    EventEnvelope::from_event(
        "main",
        "10203040",
        true,
        event_id,
        Utc::now().to_rfc3339(),
        ev,
    )
}

fn normal_user(id: &str) -> GroupAuthor {
    GroupAuthor {
        member_openid: Some(id.to_owned()),
        bot: Some(false),
        member_role: Some("member".to_owned()),
        ..Default::default()
    }
}

#[tokio::test]
async fn content_guard_enforces_foreign_links_cards_exemptions_and_live_commands() {
    let dir = TempDir::new("cg_e2e");
    let (qq_base, cap) = spawn_mock_qq_guard_server().await;
    let cg_cfg = ContentGuardConfig {
        enabled: true,
        active: true,
        mute_secs: 60,
        block_cards: true,
        block_doc_links: true,
        block_unscannable_docs: false,
        notify_on_action: true,
        ..Default::default()
    };
    let (runtime, pub_base, stop_tx) = boot_guard_host(&dir, &qq_base, cg_cfg).await;

    // 1. 普通成员发送陌生外链 -> 真实撤回 + 禁言 >= 60s + 群脱敏提醒不含广告域名 + 不写被动回复锚点
    let before_ts = Utc::now();
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "ad_1",
            "G1",
            normal_user("USER_SPAM"),
            "免费刷钻快点 https://evil-promo.top/free 领取！",
            None,
            None,
        ),
    )
    .await;

    {
        let c = cap.lock().unwrap();
        assert_eq!(c.recalls, vec![("G1".to_owned(), "msg_ad_1".to_owned())]);
        assert_eq!(c.mutes.len(), 1);
        assert_eq!(c.mutes[0].0, "G1");
        let expire_str = c.mutes[0].1["members"][0]["mute_expire_at"]
            .as_str()
            .expect("mute_expire_at present");
        let expire_dt = DateTime::parse_from_rfc3339(expire_str)
            .unwrap()
            .with_timezone(&Utc);
        let delta = (expire_dt - before_ts).num_seconds();
        assert!(delta >= 60, "mute expire delta must be >= 60s, got {delta}s");

        // 脱敏提醒绝不回显广告域名，且绝不引用被撤回的 `msg_ad_1` 或 `event_id`
        assert_eq!(c.sent_messages.len(), 1);
        let notice_str = c.sent_messages[0].1.to_string();
        assert!(!notice_str.contains("evil-promo.top"));
        assert!(c.sent_messages[0].1.get("msg_id").is_none());
        assert!(c.sent_messages[0].1.get("event_id").is_none());
    }

    // 验证被拦截消息未写入被动回复锚点：发一条主动推送消息，不应借道 `msg_ad_1`
    let _ = runtime
        .state
        .sender
        .send(
            "__host__",
            &QqSendParams {
                bot_id: "main".to_owned(),
                target: MessageTarget::Group {
                    group_openid: "G1".to_owned(),
                },
                body: MessageBody::Text("probe_anchor".to_owned()),
                render_mode: RenderMode::PlainText,
                reply_to_msg_id: None,
                reply_to_event_id: None,
                proactive: true,
                enqueue_on_quota_exceeded: false,
                idempotency_key: None,
            },
        )
        .await;
    {
        let c = cap.lock().unwrap();
        let last_msg = &c.sent_messages.last().unwrap().1;
        assert_ne!(
            last_msg.get("msg_id").and_then(|v| v.as_str()),
            Some("msg_ad_1"),
            "recalled message must NEVER be stored as passive anchor"
        );
    }

    // 2. 普通成员发陌生卡片（小程序）-> 撤回 + 禁言
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "ad_card",
            "G1",
            normal_user("USER_CARD"),
            "",
            Some(3),
            Some(ArkData {
                ark_type: Some("miniapp".to_owned()),
                prompt: Some("[QQ小程序] 广告".to_owned()),
                ..Default::default()
            }),
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().recalls.len(), 2);
    assert_eq!(cap.lock().unwrap().mutes.len(), 2);

    // 3. 白名单域名（MAA/GitHub/B站/米游社/QQ收藏）+ 白名单卡片 + 纯图片卡片 -> 零撤回零禁言
    let recalls_before = cap.lock().unwrap().recalls.len();
    for (idx, link) in [
        "https://maa.plus/guide",
        "https://github.com/example-org/example-repo",
        "https://b23.tv/BV123",
        "https://www.miyoushe.com/ys/",
        "https://sharechain.qq.com/abc",
    ]
    .iter()
    .enumerate()
    {
        dispatch_single_event(
            &runtime.state,
            make_group_event(
                &format!("wl_{idx}"),
                "G1",
                normal_user("USER_OK"),
                link,
                None,
                None,
            ),
        )
        .await;
    }
    // B站白名单卡片与纯图片卡片
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "wl_card_bili",
            "G1",
            normal_user("USER_OK"),
            "",
            Some(3),
            Some(ArkData {
                ark_type: Some("24".to_owned()),
                fields: Some(json!({ "url": "https://www.bilibili.com/video/BV1xx" })),
                ..Default::default()
            }),
        ),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "wl_card_pic",
            "G1",
            normal_user("USER_OK"),
            "",
            Some(3),
            Some(ArkData {
                ark_type: Some("picture".to_owned()),
                ..Default::default()
            }),
        ),
    )
    .await;
    assert_eq!(
        cap.lock().unwrap().recalls.len(),
        recalls_before,
        "whitelisted URLs and cards must never be recalled"
    );

    // 4. 权限豁免：群主、群管、宿主 Admin、Bot 发陌生外链均豁免
    for (tag, author) in [
        (
            "exempt_owner",
            GroupAuthor {
                member_openid: Some("OWNER_1".to_owned()),
                member_role: Some("owner".to_owned()),
                bot: Some(false),
                ..Default::default()
            },
        ),
        (
            "exempt_gadmin",
            GroupAuthor {
                member_openid: Some("GADMIN_1".to_owned()),
                member_role: Some("Admin".to_owned()),
                bot: Some(false),
                ..Default::default()
            },
        ),
        ("exempt_host_admin", normal_user("ADMIN_1")),
        (
            "exempt_bot",
            GroupAuthor {
                member_openid: Some("OTHER_BOT".to_owned()),
                bot: Some(true),
                ..Default::default()
            },
        ),
    ] {
        dispatch_single_event(
            &runtime.state,
            make_group_event(tag, "G1", author, "https://spam-exempt.top/ad", None, None),
        )
        .await;
    }
    assert_eq!(
        cap.lock().unwrap().recalls.len(),
        recalls_before,
        "owner/group-admin/host-admin/bot must be exempt"
    );

    // 5. 在线实时指令：`/外链守卫 加白 custom.test` -> 立刻放行
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "cmd_allow",
            "G1",
            normal_user("ADMIN_1"),
            "/外链守卫 加白 custom.test",
            None,
            None,
        ),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "check_custom",
            "G1",
            normal_user("USER_1"),
            "https://custom.test/a",
            None,
            None,
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().recalls.len(), recalls_before);

    // 6. `/外链守卫 删白 b23.tv` -> 立刻拦截 b23.tv
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "cmd_unallow",
            "G1",
            normal_user("ADMIN_1"),
            "/外链守卫 删白 b23.tv",
            None,
            None,
        ),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "check_b23_blocked",
            "G1",
            normal_user("USER_1"),
            "https://b23.tv/xyz",
            None,
            None,
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().recalls.len(), recalls_before + 1);

    // 7. `/外链守卫 关闭` -> 本群立刻停止拦截
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "cmd_off",
            "G1",
            normal_user("ADMIN_1"),
            "/外链守卫 关闭",
            None,
            None,
        ),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "check_off",
            "G1",
            normal_user("USER_1"),
            "https://spam-after-off.xyz/go",
            None,
            None,
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().recalls.len(), recalls_before + 1);

    // 8. 企业级卡片规范零告警 + 交互按钮 RBAC 校验
    let target_g1 = MessageTarget::Group {
        group_openid: "G1".to_owned(),
    };
    let status_card = build_status_card(&runtime.state, "main", Some(&target_g1)).await;
    let status_warnings = status_card.validate_enterprise().unwrap();
    assert!(
        status_warnings.is_empty(),
        "status card enterprise warnings: {status_warnings:?}"
    );
    let wl_card = build_whitelist_card(&runtime.state, "main", Some(&target_g1)).await;
    let wl_warnings = wl_card.validate_enterprise().unwrap();
    assert!(
        wl_warnings.is_empty(),
        "whitelist card enterprise warnings: {wl_warnings:?}"
    );

    // 普通用户点击 `host:cg:set_group:on:G1` 被拒绝（code = 4）
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "int_deny",
            "ia_deny",
            "G1",
            "USER_1",
            "host:cg:set_group:on:G1",
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().acks.last().unwrap()["code"], json!(4));

    // Admin 在 G1 伪造跨群载荷 `host:cg:set_group:off:G2` 被拒绝（code = 4）
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "int_xgroup",
            "ia_xgroup",
            "G1",
            "ADMIN_1",
            "host:cg:set_group:off:G2",
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().acks.last().unwrap()["code"], json!(4));

    // Admin 在本群点击 `host:cg:set_group:on:G1` 成功（code = 0）并重新开启 G1 防护
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "int_ok",
            "ia_ok",
            "G1",
            "ADMIN_1",
            "host:cg:set_group:on:G1",
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().acks.last().unwrap()["code"], json!(0));

    // 9. HTTP Admin API 鉴权、冲突参数校验 + `GET/PUT /admin/content-guard` 实时生效
    let http = Client::new();
    let unauth = http
        .get(format!("{pub_base}/admin/content-guard?bot_id=main"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status().as_u16(), 401);

    let conflict_scope = http
        .put(format!("{pub_base}/admin/content-guard"))
        .bearer_auth("adm_cg_secret")
        .json(&json!({
            "bot_id": "main",
            "scope": "global",
            "group_id": "G2",
            "active": false
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conflict_scope.status().as_u16(), 400);

    let get_resp: Value = http
        .get(format!(
            "{pub_base}/admin/content-guard?bot_id=main&group_id=G2"
        ))
        .bearer_auth("adm_cg_secret")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(get_resp["effective"]["active"], json!(true));

    let put_resp: Value = http
        .put(format!("{pub_base}/admin/content-guard"))
        .bearer_auth("adm_cg_secret")
        .json(&json!({
            "bot_id": "main",
            "scope": "group",
            "group_id": "G2",
            "mute_secs": 0,
            "add_allowed_domains": ["api-allowed.org"],
            "add_blocked_domains": ["github.com"]
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(put_resp["saved"], json!(true));
    assert_eq!(put_resp["effective"]["mute_secs"], json!(0));

    let recalls_g2 = cap.lock().unwrap().recalls.len();
    let mutes_g2 = cap.lock().unwrap().mutes.len();
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "g2_ok",
            "G2",
            normal_user("U_G2"),
            "https://api-allowed.org/x",
            None,
            None,
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().recalls.len(), recalls_g2);

    // G2 中 `github.com` 已被黑名单封禁且 `mute_secs = 0` -> 仅撤回不禁言
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "g2_blk",
            "G2",
            normal_user("U_G2"),
            "https://github.com/evil",
            None,
            None,
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().recalls.len(), recalls_g2 + 1);
    assert_eq!(cap.lock().unwrap().mutes.len(), mutes_g2);

    // 10. 撤回与禁言双失败时绝不发送误导性「已撤回并禁言」群提醒
    let sent_before_fail = {
        let mut g = cap.lock().unwrap();
        g.fail_recall = true;
        g.fail_mute = true;
        g.sent_messages.len()
    };
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "g1_both_fail",
            "G1",
            normal_user("U_FAIL"),
            "https://evil-fail.top/ad",
            None,
            None,
        ),
    )
    .await;
    assert_eq!(
        cap.lock().unwrap().sent_messages.len(),
        sent_before_fail,
        "must not send misleading notice when both recall and mute fail"
    );

    let _ = stop_tx.send(());
    runtime.shutdown("cg_e2e_done").await;
}

#[tokio::test]
async fn disabled_content_guard_is_completely_silent_and_hidden_from_help() {
    let dir = TempDir::new("cg_disabled");
    let (qq_base, cap) = spawn_mock_qq_guard_server().await;
    let (runtime, pub_base, stop_tx) =
        boot_guard_host(&dir, &qq_base, ContentGuardConfig::default()).await;

    // 默认 `enabled = false`：陌生外链不撤回、普通用户发 `/外链守卫` 和 `/guard` 不弹宿主拒绝卡、`/help` 隐藏不展示
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "dis_ad",
            "G1",
            normal_user("USER_1"),
            "https://evil-promo.top/ad",
            None,
            None,
        ),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "dis_cmd_user",
            "G1",
            normal_user("USER_1"),
            "/guard status",
            None,
            None,
        ),
    )
    .await;
    dispatch_single_event(
        &runtime.state,
        make_group_event(
            "dis_cmd_admin",
            "G1",
            normal_user("ADMIN_1"),
            "/外链守卫",
            None,
            None,
        ),
    )
    .await;
    assert!(cap.lock().unwrap().recalls.is_empty());
    assert!(cap.lock().unwrap().sent_messages.is_empty());

    // 禁用时点击 `host:cg:*` 按钮返回 `Failed (code = 1)`，绝不返回 `Success (0)`
    dispatch_single_event(
        &runtime.state,
        make_interaction_envelope(
            "dis_int",
            "ia_dis",
            "G1",
            "ADMIN_1",
            "host:cg:set_group:on:G1",
        ),
    )
    .await;
    assert_eq!(cap.lock().unwrap().acks.last().unwrap()["code"], json!(1));

    // 禁用时 `PUT /admin/content-guard` 返回 409 Conflict 拒绝写入
    let put_disabled = Client::new()
        .put(format!("{pub_base}/admin/content-guard"))
        .bearer_auth("adm_cg_secret")
        .json(&json!({ "bot_id": "main", "active": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(put_disabled.status().as_u16(), 409);

    let help_card = build_help_card_for_actor(
        &runtime.state,
        "main",
        "ADMIN_1",
        PermissionLevel::Admin,
        None,
        "",
    )
    .await;
    let help_json = serde_json::to_string(&help_card).unwrap();
    assert!(
        !help_json.contains("外链守卫"),
        "disabled content_guard must be hidden from /help"
    );

    let _ = stop_tx.send(());
    runtime.shutdown("cg_disabled_done").await;
}
