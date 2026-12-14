//! `qq-official-client` 单元测试（Ed25519 验签/32B seed 补齐/防重放、Token singleflight、REST 细节）。

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use qq_official_client::{
    QqApiError, QqClient, QqClientConfig, TokenManager, TokenManagerConfig, WebhookAuthError,
    derive_signing_key, sign_callback_verify, sign_webhook_request, verify_bot_appid,
    verify_webhook_request,
};
use qq_official_types::{InteractionAckCode, MediaRef, MsgType, SendMessageRequest};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

#[derive(Debug, Clone)]
struct CapturedRequest {
    request_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl CapturedRequest {
    fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == lower)
            .map(|(_, v)| v.as_str())
    }
}

async fn spawn_mock_http<F>(handler: F) -> (String, Arc<Mutex<Vec<CapturedRequest>>>)
where
    F: Fn(usize, &CapturedRequest) -> (u16, Vec<(&'static str, String)>, String)
        + Send
        + Sync
        + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_bg = Arc::clone(&captured);
    let counter = Arc::new(AtomicUsize::new(0));
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let captured_bg = Arc::clone(&captured_bg);
            let counter = Arc::clone(&counter);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                let header_end = loop {
                    let n = match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let header_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let mut lines = header_str.split("\r\n");
                let request_line = lines.next().unwrap_or_default().to_owned();
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_owned();
                        let val = v.trim().to_owned();
                        if key.eq_ignore_ascii_case("content-length") {
                            content_len = val.parse().unwrap_or(0);
                        }
                        headers.push((key, val));
                    }
                }
                while buf.len() < header_end + content_len {
                    let n = match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                }
                let body = String::from_utf8_lossy(&buf[header_end..header_end + content_len])
                    .into_owned();
                let req = CapturedRequest {
                    request_line,
                    headers,
                    body,
                };
                let idx = counter.fetch_add(1, Ordering::SeqCst);
                captured_bg.lock().await.push(req.clone());

                let (status, extra_headers, resp_body) = handler(idx, &req);
                let reason = match status {
                    200 => "OK",
                    202 => "Accepted",
                    204 => "No Content",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    429 => "Too Many Requests",
                    _ => "Error",
                };
                let mut resp = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
                for (k, v) in extra_headers {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                if status != 204 {
                    resp.push_str(&format!(
                        "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    ));
                } else {
                    resp.push_str("\r\n");
                }
                let _ = socket.write_all(resp.as_bytes()).await;
            });
        }
    });

    (format!("http://{addr}"), captured)
}

#[test]
fn ed25519_seed_padding_truncation_and_strict_verify() {
    // 短 secret (< 32 字节) 循环拼接至 32 字节
    let short_a = derive_signing_key("abc");
    let repeated = "abc".repeat(11);
    let short_b = derive_signing_key(&repeated[..32]);
    assert_eq!(short_a.to_bytes(), short_b.to_bytes());

    // 长 secret (>= 32 字节) 取前 32 字节
    let long_base = "0123456789abcdef0123456789abcdef";
    assert_eq!(
        derive_signing_key(&format!("{long_base}EXTRA_IGNORED")).to_bytes(),
        derive_signing_key(long_base).to_bytes()
    );

    // 官方 op=13 回调验证签名
    let verify_resp = sign_callback_verify("my_secret", "plain_xyz", "1733560000");
    assert_eq!(verify_resp.plain_token, "plain_xyz");
    assert_eq!(verify_resp.signature.len(), 128);
    assert!(
        verify_resp
            .signature
            .bytes()
            .all(|b| !b.is_ascii_uppercase())
    );
    verify_webhook_request(
        "my_secret",
        &verify_resp.signature,
        "1733560000",
        b"plain_xyz",
        1733560010,
        300,
    )
    .unwrap();

    // 普通 Webhook 验签与篡改 / 防重放检查
    let body = br#"{"op":0,"t":"GROUP_AT_MESSAGE_CREATE","d":{}}"#;
    let sig = sign_webhook_request("my_secret", "1733560000", body);
    verify_webhook_request("my_secret", &sig, "1733560000", body, 1733560100, 300).unwrap();

    assert_eq!(
        verify_webhook_request("my_secret", &sig, "1733560000", b"{}", 1733560100, 300),
        Err(WebhookAuthError::SignatureMismatch)
    );
    assert_eq!(
        verify_webhook_request("my_secret", &sig, "1733560000", body, 1733560500, 300),
        Err(WebhookAuthError::TimestampSkewExceeded {
            skew_secs: 500,
            max_skew_secs: 300
        })
    );
    // max_skew_secs == 0 跳过时间窗口校验
    verify_webhook_request("my_secret", &sig, "1733560000", body, 1999999999, 0).unwrap();

    // 空 secret / 非法 hex / 长度错误 / AppId 校验
    assert_eq!(
        verify_webhook_request("", &sig, "1733560000", body, 1733560000, 300),
        Err(WebhookAuthError::EmptySecret)
    );
    assert_eq!(
        verify_webhook_request("my_secret", "zzzz", "1733560000", body, 1733560000, 300),
        Err(WebhookAuthError::InvalidSignatureHex)
    );
    assert_eq!(
        verify_webhook_request("my_secret", "aabb", "1733560000", body, 1733560000, 300),
        Err(WebhookAuthError::InvalidSignatureLength { actual: 2 })
    );
    assert!(verify_bot_appid("102030", Some("102030")).is_ok());
    assert_eq!(
        verify_bot_appid("102030", Some("999999")),
        Err(WebhookAuthError::AppIdMismatch)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn token_manager_singleflight_flexible_expires_and_redaction() {
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_count);
    let (base, captured) = spawn_mock_http(move |idx, _| {
        fc.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(60));
        // 首次返回字符串 "7200"，二次返回整数 7200
        let body = if idx == 0 {
            r#"{"access_token":"tok_str_secret_1","expires_in":"7200"}"#.to_owned()
        } else {
            r#"{"access_token":"tok_int_secret_2","expires_in":7200}"#.to_owned()
        };
        (200, vec![], body)
    })
    .await;

    let cfg = TokenManagerConfig::new("app_123", "super_secret_value")
        .token_url(format!("{base}/app/getAppAccessToken"));
    assert!(!format!("{cfg:?}").contains("super_secret_value"));

    let mgr = TokenManager::new(reqwest::Client::new(), cfg).unwrap();

    // 8 路并发请求应合并为 1 次 HTTP 刷新
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let m = mgr.clone();
            tokio::spawn(async move { m.get_token().await.unwrap() })
        })
        .collect();
    for t in tasks {
        assert_eq!(t.await.unwrap(), "tok_str_secret_1");
    }
    assert_eq!(fetch_count.load(Ordering::SeqCst), 1);
    assert!(!format!("{mgr:?}").contains("tok_str_secret_1"));
    assert!(!format!("{mgr:?}").contains("super_secret_value"));
    assert!(!format!("{mgr}").contains("tok_str_secret_1"));

    // 校验请求体键名 camelCase: appId / clientSecret
    let reqs = captured.lock().await;
    let body_json: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(body_json["appId"], "app_123");
    assert_eq!(body_json["clientSecret"], "super_secret_value");
    drop(reqs);

    // 清空缓存后验证整数 expires_in
    mgr.invalidate().await;
    assert_eq!(
        mgr.authorization_header().await.unwrap(),
        "QQBot tok_int_secret_2"
    );
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn token_manager_handles_http_200_nonzero_code() {
    let (base, _) = spawn_mock_http(|_, _| {
        (
            200,
            vec![("X-Tps-trace-Id", "trace_tok_err".to_owned())],
            r#"{"code":10001,"message":"invalid clientSecret"}"#.to_owned(),
        )
    })
    .await;
    let cfg = TokenManagerConfig::new("app_1", "bad_secret").token_url(base);
    let mgr = TokenManager::new(reqwest::Client::new(), cfg).unwrap();
    let err = mgr.get_token().await.unwrap_err();
    assert_eq!(err.trace_id(), Some("trace_tok_err"));
    assert!(matches!(
        err,
        QqApiError::TokenFetch {
            code: Some(10001),
            ..
        }
    ));
}

#[tokio::test]
async fn rest_client_headers_status_codes_media_space_and_error_classification() {
    let (base, captured) = spawn_mock_http(|_, req| {
        if req.request_line.starts_with("POST /token ") {
            return (
                200,
                vec![],
                r#"{"access_token":"live_tok","expires_in":7200}"#.to_owned(),
            );
        }
        if req.request_line.starts_with("POST /v2/groups/G1/messages ") {
            return (
                202,
                vec![("X-Tps-trace-Id", "tr_send_202".to_owned())],
                json!({ "id": "msg_1", "timestamp": 1733560000u64 }).to_string(),
            );
        }
        if req.request_line.starts_with("PUT /interactions/int_1 ") {
            return (204, vec![], String::new());
        }
        if req
            .request_line
            .starts_with("POST /v2/users/U_QUOTA/messages ")
        {
            return (
                429,
                vec![("x-tps-trace-id", "tr_quota".to_owned())],
                r#"{"code":22009,"message":"push limit exceeded"}"#.to_owned(),
            );
        }
        if req
            .request_line
            .starts_with("POST /v2/users/U_RATELIMIT/messages ")
        {
            return (
                429,
                vec![("x-tps-trace-id", "tr_rl".to_owned())],
                r#"{"code":11253,"message":"too many requests"}"#.to_owned(),
            );
        }
        (
            403,
            vec![("X-Tps-trace-Id", "tr_md".to_owned())],
            r#"{"code":11292,"err_code":40054014,"message":"markdown not allowed"}"#.to_owned(),
        )
    })
    .await;

    let cfg =
        QqClientConfig::custom("90001", "sec_90001", &base).token_url(format!("{base}/token"));
    let client = QqClient::new(cfg).unwrap();

    // 即使调用方手动构造 msg_type=7 且传入空白 content，客户端也会剥离以纯图直发（避免多余气泡）
    let raw_media = SendMessageRequest {
        content: Some("   ".to_owned()),
        msg_type: MsgType::Media,
        markdown: None,
        keyboard: None,
        media: Some(MediaRef {
            file_info: "fi_1".to_owned(),
        }),
        ark: None,
        embed: None,
        message_reference: None,
        event_id: None,
        msg_id: None,
        msg_seq: None,
    };
    let sent = client.send_group_message("G1", &raw_media).await.unwrap();
    assert_eq!(sent.id, "msg_1");
    assert_eq!(sent.timestamp, "1733560000");

    // 204 无 body 正常成功
    client
        .ack_interaction("int_1", InteractionAckCode::Success)
        .await
        .unwrap();

    // 错误分类 + trace_id 提取（区分主动配额耗尽与瞬时 429 频控）
    let quota_err = client
        .send_c2c_message("U_QUOTA", &SendMessageRequest::text("hi"))
        .await
        .unwrap_err();
    assert!(quota_err.is_quota_exceeded());
    assert!(!quota_err.is_rate_limited());
    assert_eq!(quota_err.trace_id(), Some("tr_quota"));

    let rl_err = client
        .send_c2c_message("U_RATELIMIT", &SendMessageRequest::text("hi"))
        .await
        .unwrap_err();
    assert!(rl_err.is_rate_limited());
    assert!(!rl_err.is_quota_exceeded());
    assert_eq!(rl_err.trace_id(), Some("tr_rl"));

    let md_err = client
        .send_c2c_message("U_MD", &SendMessageRequest::text("hi"))
        .await
        .unwrap_err();
    assert!(md_err.is_markdown_unsupported());
    assert_eq!(md_err.trace_id(), Some("tr_md"));

    // 路径注入拦截
    assert!(client.recall_group_message("../evil", "m1").await.is_err());

    // 校验请求头 Authorization 与 X-Union-Appid 及纯图模式省略 content 字段
    let reqs = captured.lock().await;
    let send_req = reqs
        .iter()
        .find(|r| r.request_line.starts_with("POST /v2/groups/G1/messages "))
        .unwrap();
    assert_eq!(send_req.header("Authorization"), Some("QQBot live_tok"));
    assert_eq!(send_req.header("X-Union-Appid"), Some("90001"));
    let sent_body: serde_json::Value = serde_json::from_str(&send_req.body).unwrap();
    assert!(sent_body.get("content").is_none());
    assert_eq!(sent_body["msg_type"], 7);
}

#[tokio::test]
async fn token_manager_invalidate_if_generation_guards_fresh_token() {
    let fetch_count = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&fetch_count);
    let (base, _) = spawn_mock_http(move |_, _| {
        let n = fc.fetch_add(1, Ordering::SeqCst) + 1;
        (
            200,
            vec![],
            format!(r#"{{"access_token":"tok_gen_{n}","expires_in":7200}}"#),
        )
    })
    .await;

    let cfg = TokenManagerConfig::new("app_gen", "sec_gen").token_url(base);
    let mgr = TokenManager::new(reqwest::Client::new(), cfg).unwrap();

    let (t1, g1) = mgr.get_token_with_generation().await.unwrap();
    assert_eq!(t1, "tok_gen_1");
    assert_eq!(g1, 1);

    // 匹配当前代际 g1 -> 正常失效并刷新到 g2
    assert!(mgr.invalidate_if_generation(g1).await);
    let (t2, g2) = mgr.get_token_with_generation().await.unwrap();
    assert_eq!(t2, "tok_gen_2");
    assert_eq!(g2, 2);

    // 模拟迟到旧请求携带 g1 返回 401 -> 不得清掉已刷新的 g2
    assert!(!mgr.invalidate_if_generation(g1).await);
    let (t2_again, g2_again) = mgr.get_token_with_generation().await.unwrap();
    assert_eq!(t2_again, "tok_gen_2");
    assert_eq!(g2_again, 2);
    assert_eq!(fetch_count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn client_records_last_api_rtt_and_token_status_without_leaking_secret() {
    let (base, _) = spawn_mock_http(|_, req| {
        if req.request_line.contains("/token") {
            (
                200,
                vec![],
                r#"{"access_token":"secret_tok_never_expose","expires_in":3600}"#.to_owned(),
            )
        } else if req.request_line.starts_with("GET /users/@me ") {
            (
                200,
                vec![],
                r#"{"id":"bot_1","username":"ExampleBot","bot":true}"#.to_owned(),
            )
        } else {
            (404, vec![], "{}".to_owned())
        }
    })
    .await;

    let mut cfg = QqClientConfig::custom("app_rtt", "sec_rtt", &base);
    cfg.token_url = format!("{base}/token");
    let client = QqClient::new(cfg).unwrap();
    let cloned = client.clone();

    // 调用前无 RTT 记录且 token 未缓存
    assert_eq!(client.last_api_rtt_ms(), None);
    let before = client.token_status();
    assert!(!before.cached);
    assert_eq!(before.expires_in_secs, None);

    let me = client.get_me().await.unwrap();
    assert_eq!(me.username, "ExampleBot");

    // 调用后已记录 RTT（含 0 ms 区分于 None）且克隆体共享同一原子值
    assert!(client.last_api_rtt_ms().is_some());
    assert_eq!(cloned.last_api_rtt_ms(), client.last_api_rtt_ms());

    let after = client.token_status();
    assert!(after.cached);
    let ttl = after.expires_in_secs.expect("expires_in_secs present");
    assert!(ttl > 3500 && ttl <= 3600, "unexpected ttl: {ttl}");
    assert!(!format!("{after:?}").contains("secret_tok_never_expose"));
}
