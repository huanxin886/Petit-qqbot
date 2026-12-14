//! 发版推送（GitHub Release → QQ 群 APK）端到端集成测试。
//!
//! 单个本地 Mock HTTP Server 同时扮演 GitHub API / 资产 CDN（含 302 跳转）/ QQ OpenAPI /
//! COS 预签名 PUT 端点，真实走完：版本解析 → 下载校验 → 文字 → 分片上传 → `msg_type = 7`。

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bot_core::{
    BotConfig, GithubConfig, HostConfig, QuotaConfig, ReleasePushConfig, SecretCipher,
    SecretString, ServerConfig, StorageConfig,
};
use bot_host::release_push::poller::{PollOutcome, cleanup_temp_dir_with_age, poll_once};
use bot_host::{HostRuntime, build_kastron_app};
use bot_identity_github::sign_github_webhook_body;
use kastron::KastronServer;
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const ADMIN_TOKEN: &str = "adm_release_push_test";
const WEBHOOK_SECRET: &str = "wh_release_push_test";
const REPO: &str = "example-org/example-app";
const APK_NAME: &str = "ExampleApp-0.3.2-arm64-v8a.apk";
const BLOCK: usize = 100_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let p =
            std::env::temp_dir().join(format!("hx-rp-{prefix}-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone)]
struct Req {
    method: String,
    path: String,
    headers: HashMap<String, String>,
}

#[derive(Default)]
struct Mock {
    base: String,
    releases: Vec<Value>,
    assets: HashMap<String, Vec<u8>>,
    etag: String,
    reject_apk_complete: bool,
    reject_prepare: bool,
    requests: Vec<Req>,
    upload_seq: u64,
    parts: HashMap<(String, u64), Vec<u8>>,
    part_finish: Vec<Value>,
    completes: Vec<Value>,
    messages: Vec<(String, Value)>,
}

type Shared = Arc<Mutex<Mock>>;

impl Mock {
    fn assembled(&self, upload_id: &str) -> Vec<u8> {
        let mut keys: Vec<u64> = self
            .parts
            .keys()
            .filter(|(u, _)| u == upload_id)
            .map(|(_, i)| *i)
            .collect();
        keys.sort_unstable();
        keys.iter()
            .flat_map(|i| self.parts[&(upload_id.to_owned(), *i)].clone())
            .collect()
    }

    fn messages_for(&self, gid: &str) -> Vec<Value> {
        self.messages
            .iter()
            .filter(|(g, _)| g == gid)
            .map(|(_, v)| v.clone())
            .collect()
    }
}

struct Resp {
    status: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn json_resp(status: &'static str, v: &Value) -> Resp {
    Resp {
        status,
        headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
        body: serde_json::to_vec(v).unwrap(),
    }
}

fn route(m: &mut Mock, req: &Req, body: &[u8]) -> Resp {
    let json_body: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let (path, _query) = req.path.split_once('?').unwrap_or((req.path.as_str(), ""));
    let segs: Vec<&str> = path.split('/').collect();
    let releases_prefix = format!("/repos/{REPO}/releases");
    match (req.method.as_str(), path) {
        ("POST", "/token") => json_resp(
            "200 OK",
            &json!({"access_token":"tok_rp","expires_in":7200}),
        ),
        ("GET", p) if p == releases_prefix => {
            if req.headers.get("if-none-match") == Some(&m.etag) {
                return Resp {
                    status: "304 Not Modified",
                    headers: vec![],
                    body: vec![],
                };
            }
            let mut r = json_resp("200 OK", &Value::Array(m.releases.clone()));
            r.headers.push(("ETag".to_owned(), m.etag.clone()));
            r
        }
        ("GET", p) if p.starts_with(&format!("{releases_prefix}/tags/")) => {
            let tag = segs.last().copied().unwrap_or("");
            match m.releases.iter().find(|r| r["tag_name"] == tag) {
                Some(r) => json_resp("200 OK", r),
                None => json_resp("404 Not Found", &json!({"message":"Not Found"})),
            }
        }
        ("GET", p) if p.starts_with("/dl/") => Resp {
            status: "302 Found",
            headers: vec![("Location".to_owned(), format!("/cdn/{}", &p[4..]))],
            body: vec![],
        },
        ("GET", p) if p.starts_with("/cdn/") => match m.assets.get(&p[5..]) {
            Some(bytes) => Resp {
                status: "200 OK",
                headers: vec![(
                    "Content-Type".to_owned(),
                    "application/octet-stream".to_owned(),
                )],
                body: bytes.clone(),
            },
            None => json_resp("404 Not Found", &json!({})),
        },
        ("PUT", p) if p.starts_with("/cos/") => {
            let idx: u64 = segs[3].parse().unwrap();
            m.parts.insert((segs[2].to_owned(), idx), body.to_vec());
            Resp {
                status: "200 OK",
                headers: vec![],
                body: vec![],
            }
        }
        ("POST", p) if p.ends_with("/upload_prepare") => {
            if m.reject_prepare {
                return json_resp(
                    "400 Bad Request",
                    &json!({"code":10000,"message":"不支持的操作"}),
                );
            }
            m.upload_seq += 1;
            let upload_id = format!("up_{}", m.upload_seq);
            let size: usize = json_body["file_size"].as_str().unwrap().parse().unwrap();
            let parts: Vec<Value> = (0..size.div_ceil(BLOCK))
                .map(|i| {
                    // 故意混用 int / string，覆盖宽松反序列化。
                    let index = if i % 2 == 0 {
                        json!(i)
                    } else {
                        json!(i.to_string())
                    };
                    json!({
                        "index": index,
                        "presigned_url": format!("{}/cos/{upload_id}/{i}?sign=SECRET_SIG", m.base),
                        "block_size": BLOCK.to_string(),
                    })
                })
                .collect();
            json_resp(
                "200 OK",
                &json!({
                    "upload_id": upload_id,
                    "block_size": BLOCK,
                    "parts": parts,
                    "upload_config": {"concurrency": "2", "retry_timeout": 30, "retry_delay": "0"}
                }),
            )
        }
        ("POST", p) if p.ends_with("/upload_part_finish") => {
            m.part_finish.push(json_body);
            json_resp("200 OK", &json!({}))
        }
        ("POST", p) if p.ends_with("/files") => {
            let name = json_body["file_name"].as_str().unwrap_or("").to_owned();
            let upload_id = json_body["upload_id"].as_str().unwrap_or("").to_owned();
            m.completes.push(json_body);
            if m.reject_apk_complete && name.ends_with(".apk") {
                return json_resp(
                    "400 Bad Request",
                    &json!({"code":850019,"message":"不支持的文件格式"}),
                );
            }
            json_resp(
                "200 OK",
                &json!({"file_uuid":"uuid","file_info":format!("FI_{upload_id}"),"ttl":3600}),
            )
        }
        ("POST", p) if p.ends_with("/messages") => {
            m.messages.push((segs[3].to_owned(), json_body));
            let n = m.messages.len();
            json_resp(
                "200 OK",
                &json!({"id":format!("m_{n}"),"timestamp":"2026-12-09T00:00:00Z"}),
            )
        }
        _ => json_resp("404 Not Found", &json!({"message":"unrouted"})),
    }
}

async fn spawn_mock(setup: impl FnOnce(&mut Mock)) -> (String, Shared) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let shared: Shared = Arc::new(Mutex::new(Mock {
        base: base.clone(),
        etag: "\"etag-1\"".to_owned(),
        ..Default::default()
    }));
    setup(&mut shared.lock().unwrap());
    let bg = Arc::clone(&shared);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&bg);
            tokio::spawn(async move {
                let Some((req, body)) = read_request(&mut stream).await else {
                    return;
                };
                let resp = {
                    let mut m = st.lock().unwrap();
                    m.requests.push(req.clone());
                    route(&mut m, &req, &body)
                };
                let mut out = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp.status,
                    resp.body.len()
                );
                for (k, v) in &resp.headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                let mut bytes = out.into_bytes();
                bytes.extend_from_slice(&resp.body);
                let _ = stream.write_all(&bytes).await;
            });
        }
    });
    (base, shared)
}

async fn read_request(stream: &mut tokio::net::TcpStream) -> Option<(Req, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 16 * 1024];
    let mut total: Option<usize> = None;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
        if total.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let head = String::from_utf8_lossy(&raw[..pos]);
            let cl = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            total = Some(pos + 4 + cl);
        }
        if total.is_some_and(|t| raw.len() >= t) {
            break;
        }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_owned();
    let path = first.next()?.to_owned();
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    Some((
        Req {
            method,
            path,
            headers,
        },
        raw[split + 4..].to_vec(),
    ))
}

fn apk_bytes() -> Vec<u8> {
    (0..250_000u32)
        .map(|i| (i.wrapping_mul(31) % 251) as u8)
        .collect()
}

fn sha_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

fn release_json(base: &str, id: u64, tag: &str, published: &str, with_assets: bool) -> Value {
    let ver = tag.trim_start_matches('v');
    let apk = format!("ExampleApp-{ver}-arm64-v8a.apk");
    let assets = if with_assets {
        json!([
            {"id": id * 10, "name": apk, "size": 250_000, "browser_download_url": format!("{base}/dl/{apk}")},
            {"id": id * 10 + 1, "name": format!("{apk}.sha256"), "size": 90, "browser_download_url": format!("{base}/dl/{apk}.sha256")},
            {"id": id * 10 + 2, "name": "SHA256SUMS.txt", "size": 90, "browser_download_url": format!("{base}/dl/SHA256SUMS.txt")}
        ])
    } else {
        json!([])
    };
    json!({
        "id": id,
        "tag_name": tag,
        "name": format!("ExampleApp {ver}"),
        "body": "## 更新\n- **修复** 闪退 [#1](https://github.com/x/1)\n![img](https://x/y.png)",
        "html_url": format!("https://github.com/{REPO}/releases/tag/{tag}"),
        "draft": false,
        "prerelease": tag.contains('-'),
        "published_at": published,
        "assets": assets,
    })
}

/// 标准场景：v0.3.2 正式版（带 APK + sha256），更新的 preview 版与更旧的 beta 版。
fn standard_setup(m: &mut Mock, sha_override: Option<&str>) {
    let base = m.base.clone();
    let apk = apk_bytes();
    let sha = sha_override.map_or_else(|| sha_hex(&apk), ToOwned::to_owned);
    m.assets.insert(APK_NAME.to_owned(), apk);
    m.assets.insert(
        format!("{APK_NAME}.sha256"),
        format!("{sha}  {APK_NAME}\n").into_bytes(),
    );
    m.assets.insert(
        "SHA256SUMS.txt".to_owned(),
        format!("{sha}  {APK_NAME}\n").into_bytes(),
    );
    m.releases = vec![
        release_json(
            &base,
            3,
            "v0.3.3-preview.20261210.1",
            "2026-12-10T00:00:00Z",
            true,
        ),
        release_json(&base, 2, "v0.3.2", "2026-12-09T00:00:00Z", true),
        release_json(&base, 1, "v0.3.1-beta.1", "2026-12-05T00:00:00Z", false),
    ];
}

struct Host {
    runtime: HostRuntime,
    base: String,
    temp_dir: PathBuf,
    _stop: oneshot::Sender<()>,
    _dir: TempDir,
}

async fn boot_host(mock_base: &str) -> Host {
    let dir = TempDir::new("host");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}");
    let temp_dir = dir.0.join("tmp_rp");
    let cfg = HostConfig {
        server: ServerConfig {
            bind_addr: addr.to_string(),
            public_base_url: Some(base.clone()),
            admin_tokens: vec![SecretString::new(ADMIN_TOKEN)],
            ..Default::default()
        },
        storage: StorageConfig {
            db_path: dir.0.join("host.db"),
            plugins_dir: dir.0.join("plugins"),
            plugins_data_dir: dir.0.join("data/plugins"),
            media_dir: dir.0.join("data/media"),
            ..Default::default()
        },
        bots: vec![BotConfig {
            id: "main".to_owned(),
            app_id: "10203040".to_owned(),
            app_secret: Some(SecretString::new("qq_rp_secret_123456")),
            app_secret_env: None,
            sandbox: true,
            api_base_url: Some(mock_base.to_owned()),
            token_url: Some(format!("{mock_base}/token")),
            default_render_mode: Default::default(),
            markdown_template_id: None,
            template_param_mapping: None,
            enabled: true,
        }],
        quota: QuotaConfig {
            group_monthly_limit: 1000,
            ..Default::default()
        },
        github: GithubConfig {
            enabled: true,
            client_id: Some("Iv1.rp_test".to_owned()),
            client_secret: Some(SecretString::new("gh_rp_client_secret")),
            webhook_secret: Some(SecretString::new(WEBHOOK_SECRET)),
            api_base_url: mock_base.to_owned(),
            ..Default::default()
        },
        release_push: ReleasePushConfig {
            enabled: true,
            target_group_openids: vec!["GROUPA".to_owned(), "GROUPB".to_owned()],
            test_group_openid: Some("TESTG".to_owned()),
            poll_interval_secs: 0,
            mirror_url: "https://mirrorchyan.com/zh/projects?rid=ExampleApp".to_owned(),
            temp_dir: Some(temp_dir.clone()),
            ..Default::default()
        },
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
    let resolved_temp = runtime
        .state
        .config
        .release_push
        .resolved_temp_dir(&runtime.state.config.storage.db_path);
    Host {
        runtime,
        base,
        temp_dir: resolved_temp,
        _stop: stop_tx,
        _dir: dir,
    }
}

async fn trigger(host: &Host, body: Value) -> Value {
    let resp = Client::new()
        .post(format!("{}/admin/release-push/trigger", host.base))
        .bearer_auth(ADMIN_TOKEN)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let v: Value = resp.json().await.unwrap();
    v.get("data").cloned().unwrap_or(v)
}

fn temp_files(host: &Host) -> usize {
    std::fs::read_dir(&host.temp_dir).map_or(0, |d| d.count())
}

#[tokio::test]
async fn latest_full_chain_idempotency_force_and_cleanup() {
    let (mock_base, mock) = spawn_mock(|m| standard_setup(m, None)).await;
    let host = boot_host(&mock_base).await;

    // dry-run：latest 跳过更新的 preview，解析为 v0.3.2，不发任何消息。
    let dry = trigger(
        &host,
        json!({"tag": "latest", "target": "test", "dry_run": true}),
    )
    .await;
    assert_eq!(dry["tag"], "v0.3.2", "{dry}");
    assert_eq!(dry["groups"][0]["group_openid"], "TESTG");
    assert!(mock.lock().unwrap().messages.is_empty());

    // 省略 tag 等价 latest，完整链路。
    let rep = trigger(&host, json!({"target": "test"})).await;
    assert_eq!(rep["tag"], "v0.3.2", "{rep}");
    assert_eq!(rep["asset"]["checksum"], "verified");
    let g = &rep["groups"][0];
    assert_eq!(g["text_sent"], true, "{rep}");
    assert_eq!(g["file_info_obtained"], true, "{rep}");
    assert_eq!(g["file_sent"], true, "{rep}");
    assert_eq!(g["status"], "delivered");
    {
        let m = mock.lock().unwrap();
        let msgs = m.messages_for("TESTG");
        assert_eq!(msgs.len(), 2, "{msgs:?}");
        let md = msgs[0]["markdown"]["content"]
            .as_str()
            .expect("release notice should send native markdown");
        assert!(msgs[0]["msg_type"] == 2, "{:?}", msgs[0]);
        assert!(
            md.contains("v0.3.2") && md.contains("**修复** 闪退")
                || (md.contains("/media/") && md.contains("px")),
            "{md}"
        );
        if !md.contains("/media/") {
            assert!(!md.contains("![img]"));
        }
        assert!(!md.contains("安装包"));
        let kb_json = msgs[0].get("keyboard").expect("keyboard buttons").to_string();
        assert!(kb_json.contains("GitHub") && kb_json.contains("Mirror酱"), "{kb_json}");
        assert_eq!(msgs[1]["msg_type"], 7);
        assert_eq!(msgs[1]["media"]["file_info"], "FI_up_1");
        assert!(msgs[1].get("msg_id").is_none());
        // 分片重组后与原 APK 完全一致，part_finish 的 md5 与实际字节对应。
        assert_eq!(m.assembled("up_1"), apk_bytes());
        assert_eq!(m.part_finish.len(), 3);
        for pf in &m.part_finish {
            let idx = pf["part_index"].as_u64().unwrap();
            let bytes = &m.parts[&("up_1".to_owned(), idx)];
            assert_eq!(pf["block_size"], bytes.len().to_string());
            assert_eq!(pf["md5"].as_str().unwrap().len(), 32);
        }
        assert_eq!(m.completes[0]["file_type"], 4);
        assert_eq!(m.completes[0]["srv_send_msg"], false);
        // 预签名 PUT 绝不能带 QQ 鉴权头。
        let puts: Vec<&Req> = m.requests.iter().filter(|r| r.method == "PUT").collect();
        assert_eq!(puts.len(), 3);
        for p in puts {
            assert!(!p.headers.contains_key("authorization"), "{p:?}");
            assert!(!p.headers.contains_key("x-union-appid"), "{p:?}");
        }
        // QQ OpenAPI 调用应带鉴权（对照组）。
        assert!(m.requests.iter().any(
            |r| r.path.ends_with("/upload_prepare") && r.headers.contains_key("authorization")
        ));
    }
    assert_eq!(temp_files(&host), 0, "temp files must be cleaned");

    // 重复触发被幂等拦截。
    let again = trigger(&host, json!({"tag": "v0.3.2", "target": "test"})).await;
    assert_eq!(again["skipped"], "all_groups_done", "{again}");
    assert_eq!(again["groups"][0]["skipped"], "already_delivered");
    assert_eq!(mock.lock().unwrap().messages.len(), 2);

    // force 重推。
    let forced = trigger(
        &host,
        json!({"tag": "v0.3.2", "target": "test", "force": true}),
    )
    .await;
    assert_eq!(forced["groups"][0]["file_sent"], true, "{forced}");
    assert_eq!(mock.lock().unwrap().messages.len(), 4);

    // preview 版本默认被过滤，force 可越过（dry-run 验证）。
    let preview = trigger(
        &host,
        json!({"tag": "v0.3.3-preview.20261210.1", "target": "test"}),
    )
    .await;
    assert_eq!(preview["skipped"], "preview_tag");
    let preview_forced = trigger(
        &host,
        json!({"tag": "v0.3.3-preview.20261210.1", "target": "test", "force": true, "dry_run": true}),
    )
    .await;
    assert!(preview_forced.get("skipped").is_none(), "{preview_forced}");

    let status: Value = Client::new()
        .get(format!(
            "{}/admin/release-push/status?bot_id=main",
            host.base
        ))
        .bearer_auth(ADMIN_TOKEN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let status = status.get("data").cloned().unwrap_or(status);
    assert_eq!(status["recent"][0]["tag"], "v0.3.2", "{status}");
    assert_eq!(status["recent"][0]["status"], "delivered");
    host.runtime.shutdown("test done").await;
}

#[tokio::test]
async fn apk_rejected_with_850019_falls_back_to_stored_zip() {
    let (mock_base, mock) = spawn_mock(|m| {
        standard_setup(m, None);
        m.reject_apk_complete = true;
    })
    .await;
    let host = boot_host(&mock_base).await;
    let rep = trigger(
        &host,
        json!({"tag": "v0.3.2", "target": "group", "group_openid": "GROUPZ"}),
    )
    .await;
    let g = &rep["groups"][0];
    assert_eq!(g["zip_fallback_used"], true, "{rep}");
    assert_eq!(g["uploads"][0]["error"]["code"], 850_019);
    assert_eq!(g["uploads"][0]["error"]["http_status"], 400);
    assert_eq!(g["uploads"][1]["zipped"], true);
    assert_eq!(g["file_sent"], true);
    assert_eq!(g["status"], "delivered");
    {
        let m = mock.lock().unwrap();
        assert_eq!(m.completes[1]["file_name"], format!("{APK_NAME}.zip"));
        let zip = m.assembled("up_2");
        assert_eq!(&zip[..4], b"PK\x03\x04");
        assert_eq!(u16::from_le_bytes([zip[8], zip[9]]), 0, "STORED");
        let start = 30 + APK_NAME.len();
        assert_eq!(&zip[start..start + 250_000], &apk_bytes()[..]);
        let msgs = m.messages_for("GROUPZ");
        assert_eq!(msgs[1]["media"]["file_info"], "FI_up_2");
    }
    assert_eq!(temp_files(&host), 0);
    host.runtime.shutdown("test done").await;
}

#[tokio::test]
async fn file_not_allowed_still_sends_text_and_records_text_only() {
    let (mock_base, mock) = spawn_mock(|m| {
        standard_setup(m, None);
        m.reject_prepare = true;
    })
    .await;
    let host = boot_host(&mock_base).await;
    let rep = trigger(&host, json!({"tag": "v0.3.2", "target": "test"})).await;
    let g = &rep["groups"][0];
    assert_eq!(g["text_sent"], true, "{rep}");
    assert_eq!(g["file_info_obtained"], false);
    assert_eq!(g["zip_fallback_used"], false);
    assert_eq!(g["file_error"]["stage"], "upload_prepare");
    assert_eq!(g["file_error"]["http_status"], 400);
    assert_eq!(g["file_error"]["code"], 10_000);
    assert_eq!(g["status"], "text_only");
    assert_eq!(mock.lock().unwrap().messages_for("TESTG").len(), 1);

    let again = trigger(&host, json!({"tag": "v0.3.2", "target": "test"})).await;
    // 文件失败次数未耗尽时，跳过已发文字，只尝试补发文件；此处打开 upload_prepare 验证无重复文字直接升级 delivered！
    mock.lock().unwrap().reject_prepare = false;
    let recovered = trigger(&host, json!({"tag": "v0.3.2", "target": "test"})).await;
    assert_eq!(recovered["groups"][0]["text_skipped_already_sent"], true, "{recovered}");
    assert_eq!(recovered["groups"][0]["text_sent"], false);
    assert_eq!(recovered["groups"][0]["file_sent"], true);
    assert_eq!(recovered["groups"][0]["status"], "delivered");
    // 共有两条消息：第1次文字 + 第2次补发文件（中间 reject 时文字也没重发）。
    assert_eq!(again["groups"][0]["text_skipped_already_sent"], true);
    assert_eq!(mock.lock().unwrap().messages_for("TESTG").len(), 2);
    assert_eq!(temp_files(&host), 0);
    host.runtime.shutdown("test done").await;
}

#[tokio::test]
async fn checksum_mismatch_aborts_without_sending_or_marking() {
    let bad = "0".repeat(64);
    let (mock_base, mock) = spawn_mock(|m| standard_setup(m, Some(&bad))).await;
    let host = boot_host(&mock_base).await;
    for _ in 0..2 {
        let rep = trigger(&host, json!({"tag": "v0.3.2", "target": "all"})).await;
        assert!(
            rep["error"]
                .as_str()
                .unwrap_or("")
                .starts_with("checksum_mismatch"),
            "{rep}"
        );
        assert_eq!(rep["asset"]["checksum"], "mismatch");
        assert!(
            rep.get("skipped").is_none(),
            "must not be marked as delivered: {rep}"
        );
    }
    {
        let m = mock.lock().unwrap();
        assert!(m.messages.is_empty());
        assert!(m.completes.is_empty());
    }
    assert_eq!(temp_files(&host), 0);
    host.runtime.shutdown("test done").await;
}

#[tokio::test]
async fn poll_seeds_first_run_and_webhook_pushes_all_targets() {
    let (mock_base, mock) = spawn_mock(|m| standard_setup(m, None)).await;
    let host = boot_host(&mock_base).await;
    let state = host.runtime.state.clone();

    // 首次轮询只记种子，不推送；带 ETag 的第二轮命中 304。
    let mut etag = None;
    match poll_once(&state, &mut etag).await {
        PollOutcome::Seeded { tag } => assert_eq!(tag, "v0.3.2"),
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(
        poll_once(&state, &mut etag).await,
        PollOutcome::NotModified
    ));
    assert!(mock.lock().unwrap().messages.is_empty());

    let send_webhook = |payload: Value, delivery: &'static str| {
        let base = host.base.clone();
        async move {
            let body = serde_json::to_vec(&payload).unwrap();
            Client::new()
                .post(format!("{base}/webhook/github"))
                .header("x-github-event", "release")
                .header("x-github-delivery", delivery)
                .header(
                    "x-hub-signature-256",
                    sign_github_webhook_body(WEBHOOK_SECRET, &body),
                )
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    // 预览版 published 事件被过滤。
    let preview = mock.lock().unwrap().releases[0].clone();
    let st = send_webhook(
        json!({"action": "published", "release": preview, "repository": {"full_name": REPO}}),
        "d-preview",
    )
    .await;
    assert_eq!(st, 200);

    let release = mock.lock().unwrap().releases[1].clone();
    let st = send_webhook(
        json!({"action": "published", "release": release, "repository": {"full_name": "Example-Org/example-app"}}),
        "d-release",
    )
    .await;
    assert_eq!(st, 200);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let done = {
            let m = mock.lock().unwrap();
            m.messages_for("GROUPA").len() == 2 && m.messages_for("GROUPB").len() == 2
        };
        if done {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "webhook push timed out"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    {
        let m = mock.lock().unwrap();
        assert!(m.messages.iter().all(|(_, v)| {
            v["content"].as_str().is_none_or(|c| !c.contains("preview"))
                && v["markdown"]["content"]
                    .as_str()
                    .is_none_or(|c| !c.contains("preview"))
        }));
        assert_eq!(m.messages.len(), 4);
    }

    // 轮询（ETag 变化后重新拉取）看到同一版本：各群已记账，不会重复推送。
    mock.lock().unwrap().etag = "\"etag-2\"".to_owned();
    match poll_once(&state, &mut etag).await {
        PollOutcome::SeedIsLatest { tag } => assert_eq!(tag, "v0.3.2"),
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(mock.lock().unwrap().messages.len(), 4);
    host.runtime.shutdown("test done").await;
}

#[tokio::test]
async fn test_group_delivery_does_not_bypass_poll_baseline_and_safe_temp_cleanup() {
    let (mock_base, mock) = spawn_mock(|m| standard_setup(m, None)).await;
    let host = boot_host(&mock_base).await;
    let state = host.runtime.state.clone();

    // 1. 先向测试群手动推一次 v0.3.2，正式群尚无轮询基线。
    let rep = trigger(&host, json!({"tag": "v0.3.2", "target": "test"})).await;
    assert_eq!(rep["groups"][0]["status"], "delivered");
    assert_eq!(mock.lock().unwrap().messages_for("GROUPA").len(), 0);

    // 2. 启动后首次轮询：绝不能被测试群投递记录骗过而把 v0.3.2 刷进正式群！
    let mut etag = None;
    match poll_once(&state, &mut etag).await {
        PollOutcome::Seeded { tag } => assert_eq!(tag, "v0.3.2"),
        other => panic!("expected Seeded, got {other:?}"),
    }
    assert_eq!(mock.lock().unwrap().messages_for("GROUPA").len(), 0);

    // 3. 安全临时文件清理：绝不删普通用户文件，只删符合 `rp_` 前缀且超龄的残留。
    let clean_dir = host
        .runtime
        .state
        .config
        .release_push
        .resolved_temp_dir(&host.runtime.state.config.storage.db_path);
    std::fs::create_dir_all(&clean_dir).unwrap();
    let unrelated = clean_dir.join("host.db");
    let stale_rp = clean_dir.join("rp_deadbeef.apk.part");
    std::fs::write(&unrelated, b"keep-me").unwrap();
    std::fs::write(&stale_rp, b"temp-data").unwrap();
    cleanup_temp_dir_with_age(&clean_dir, Duration::from_secs(0)).await;
    assert!(unrelated.exists(), "must never delete non-rp_ files");
    assert!(!stale_rp.exists(), "expired rp_ temp file must be removed");

    host.runtime.shutdown("test done").await;
}

#[tokio::test]
async fn asset_digest_mismatch_aborts_without_sidecar() {
    let (mock_base, mock) = spawn_mock(|m| {
        standard_setup(m, None);
        // 去掉全部 sidecar 校验文件，仅在 APK 资产上设错误 digest。
        m.assets.remove(&format!("{APK_NAME}.sha256"));
        m.assets.remove("SHA256SUMS.txt");
        if let Some(assets) = m.releases[1]["assets"].as_array_mut() {
            assets.retain(|a| a["name"] == APK_NAME);
            assets[0]["digest"] = json!(format!("sha256:{}", "f".repeat(64)));
        }
    })
    .await;
    let host = boot_host(&mock_base).await;
    let rep = trigger(&host, json!({"tag": "v0.3.2", "target": "test"})).await;
    assert!(
        rep["error"]
            .as_str()
            .unwrap_or("")
            .starts_with("checksum_mismatch"),
        "{rep}"
    );
    assert_eq!(rep["asset"]["checksum"], "mismatch");
    assert!(mock.lock().unwrap().messages.is_empty());
    host.runtime.shutdown("test done").await;
}
