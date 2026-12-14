import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker, {
  CSP_HEADER,
  MAX_TICKET_BODY_BYTES,
  handleRequest,
} from "../src/worker.mjs";

const ORIGIN = "https://verify.example.com";
const UPSTREAM = "https://bot.example.com";
const VALID_TICKET = "AbCdEf0123456789_xyz-987654";

function createMockAssets(files = {}) {
  const defaultFiles = {
    "/index.html": { body: "<!doctype html><title>index</title>", type: "text/html; charset=utf-8" },
    "/guide.html": { body: "<!doctype html><title>guide</title>", type: "text/html; charset=utf-8" },
    "/result.html": { body: "<!doctype html><title>result</title>", type: "text/html; charset=utf-8" },
    "/404.html": { body: "<!doctype html><title>404</title>", type: "text/html; charset=utf-8" },
    "/favicon.svg": { body: "<svg/>", type: "image/svg+xml" },
    "/assets/theme.js": { body: "/* theme */", type: "application/javascript; charset=utf-8" },
    ...files,
  };
  const requested = [];
  return {
    requested,
    async fetch(req) {
      const p = new URL(req.url).pathname;
      requested.push({ method: req.method, path: p });
      const entry = defaultFiles[p];
      if (!entry) {
        return new Response("not found", { status: 404 });
      }
      const headers = new Headers({ "Content-Type": entry.type });
      if (entry.setCookie) {
        headers.set("Set-Cookie", entry.setCookie);
      }
      return new Response(req.method === "HEAD" ? null : entry.body, {
        status: 200,
        headers,
      });
    },
  };
}

function assertSecurityHeaders(res) {
  const csp = res.headers.get("Content-Security-Policy");
  assert.equal(csp, CSP_HEADER);
  assert.ok(!csp.includes("unsafe-inline"), "CSP 不得包含 unsafe-inline");
  assert.ok(!csp.includes("unsafe-eval"), "CSP 不得包含 unsafe-eval");
  assert.equal(res.headers.get("X-Frame-Options"), "DENY");
  assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(res.headers.get("Referrer-Policy"), "no-referrer");
  assert.equal(
    res.headers.get("Permissions-Policy"),
    "camera=(), microphone=(), geolocation=(), payment=()"
  );
  assert.equal(
    res.headers.get("Strict-Transport-Security"),
    "max-age=31536000; includeSubDomains"
  );
}

function neverCalledFetch() {
  return async () => {
    throw new Error("不应触发上游 fetch");
  };
}

describe("安全拦截与 /healthz", () => {
  it("屏蔽敏感管理/文档/Webhook 路径及其编码变体", async () => {
    const blocked = [
      "/admin",
      "/admin/plugins",
      "/ADMIN/secret",
      "/%61dmin",
      "/admin%2fusers",
      "//admin/x",
      "/openapi.json",
      "/docs",
      "/docs/swagger",
      "/webhook",
      "/webhook/qq/main",
      "/%E0%A4%A",
    ];
    const assets = createMockAssets();

    for (const path of blocked) {
      const res = await handleRequest(
        new Request(`${ORIGIN}${path}`),
        { ASSETS: assets, API_ORIGIN: UPSTREAM },
        { fetch: neverCalledFetch() }
      );
      assert.equal(res.status, 404, `路径 ${path} 必须返回 404`);
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      assertSecurityHeaders(res);
      const body = await res.json();
      assert.equal(body.error, "not_found");
    }
    assert.equal(assets.requested.length, 0);
  });

  it("GET /healthz 返回 200 JSON，非 GET 返回 405", async () => {
    const okRes = await worker.fetch(new Request(`${ORIGIN}/healthz`), {});
    assert.equal(okRes.status, 200);
    assert.equal(okRes.headers.get("Cache-Control"), "no-store");
    assertSecurityHeaders(okRes);
    assert.deepEqual(await okRes.json(), { status: "ok", service: "hx-qqbot-web" });

    const badRes = await worker.fetch(
      new Request(`${ORIGIN}/healthz`, { method: "POST" }),
      {}
    );
    assert.equal(badRes.status, 405);
    assert.equal(badRes.headers.get("Allow"), "GET");
    assertSecurityHeaders(badRes);
  });
});

describe("GET /api/oauth/meta 代理", () => {
  it("剥离 Cookie/Authorization 并透传 200 JSON（no-cache）", async () => {
    let seenUrl = "";
    let seenInit = null;
    const mockMeta = {
      bot_name: "ExampleBot",
      github_enabled: true,
      github_verify_enabled: true,
    };

    const res = await handleRequest(
      new Request(`${ORIGIN}/api/oauth/meta`, {
        headers: {
          Cookie: "session=secret",
          Authorization: "Bearer super-secret",
        },
      }),
      { API_ORIGIN: `${UPSTREAM}/` },
      {
        fetch: async (url, init) => {
          seenUrl = url;
          seenInit = init;
          return new Response(JSON.stringify(mockMeta), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        },
      }
    );

    assert.equal(seenUrl, `${UPSTREAM}/api/oauth/meta`);
    assert.equal(seenInit.method, "GET");
    assert.equal(seenInit.redirect, "manual");
    const forwardedHeaders = new Headers(seenInit.headers);
    assert.equal(forwardedHeaders.get("Cookie"), null);
    assert.equal(forwardedHeaders.get("Authorization"), null);

    assert.equal(res.status, 200);
    assert.equal(res.headers.get("Cache-Control"), "no-cache");
    assertSecurityHeaders(res);
    assert.deepEqual(await res.json(), mockMeta);
  });

  it("非 GET 返回 405", async () => {
    const res = await handleRequest(
      new Request(`${ORIGIN}/api/oauth/meta`, { method: "POST" }),
      { API_ORIGIN: UPSTREAM },
      { fetch: neverCalledFetch() }
    );
    assert.equal(res.status, 405);
    assert.equal(res.headers.get("Allow"), "GET");
    assertSecurityHeaders(res);
  });

  it("上游异常/非 200/非 JSON 统一映射为 502 脱敏 JSON", async () => {
    const cases = [
      async () => new Response("internal trace: /srv/secret", { status: 500 }),
      async () => new Response("", { status: 302, headers: { Location: "https://evil.test" } }),
      async () => new Response("<html>bad gateway</html>", { status: 200 }),
      async () => {
        throw new Error("ECONNREFUSED 10.0.0.8:8080");
      },
    ];

    for (const fn of cases) {
      const res = await handleRequest(
        new Request(`${ORIGIN}/api/oauth/meta`),
        { API_ORIGIN: UPSTREAM },
        { fetch: fn }
      );
      assert.equal(res.status, 502);
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      assertSecurityHeaders(res);
      const text = await res.text();
      assert.ok(!text.includes("10.0.0.8"));
      assert.ok(!text.includes("/srv/secret"));
      const json = JSON.parse(text);
      assert.equal(json.error, "upstream_unavailable");
    }
  });
});

describe("POST /api/oauth/ticket 代理", () => {
  it("非 POST 返回 405，非 application/json 返回 415", async () => {
    const getRes = await handleRequest(
      new Request(`${ORIGIN}/api/oauth/ticket`, { method: "GET" }),
      { API_ORIGIN: UPSTREAM },
      { fetch: neverCalledFetch() }
    );
    assert.equal(getRes.status, 405);
    assert.equal(getRes.headers.get("Allow"), "POST");
    assertSecurityHeaders(getRes);

    const ctRes = await handleRequest(
      new Request(`${ORIGIN}/api/oauth/ticket`, {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: JSON.stringify({ ticket: VALID_TICKET }),
      }),
      { API_ORIGIN: UPSTREAM },
      { fetch: neverCalledFetch() }
    );
    assert.equal(ctRes.status, 415);
    assertSecurityHeaders(ctRes);
  });

  it("拒绝超 4096 字节请求体（Content-Length 与流式 chunked 双重拦截）", async () => {
    const oversized = JSON.stringify({ ticket: "a".repeat(MAX_TICKET_BODY_BYTES + 10) });
    const clRes = await handleRequest(
      new Request(`${ORIGIN}/api/oauth/ticket`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(oversized)),
        },
        body: oversized,
      }),
      { API_ORIGIN: UPSTREAM },
      { fetch: neverCalledFetch() }
    );
    assert.equal(clRes.status, 413);
    assert.equal(clRes.headers.get("Cache-Control"), "no-store");
    assertSecurityHeaders(clRes);

    let cancelled = false;
    let emitted = 0;
    const stream = new ReadableStream({
      pull(controller) {
        emitted += 1;
        controller.enqueue(new Uint8Array(1024).fill(97));
        if (emitted >= 10) controller.close();
      },
      cancel() {
        cancelled = true;
      },
    });

    const chunkedRes = await handleRequest(
      new Request(`${ORIGIN}/api/oauth/ticket`, {
        method: "POST",
        headers: { "Content-Type": "application/json; charset=utf-8" },
        body: stream,
        duplex: "half",
      }),
      { API_ORIGIN: UPSTREAM },
      { fetch: neverCalledFetch() }
    );
    assert.equal(chunkedRes.status, 413);
    assert.equal(cancelled, true, "超出字节上限时必须立即 cancel ReadableStream");
    assertSecurityHeaders(chunkedRes);
  });

  it("拒绝非法或格式不符的 ticket", async () => {
    const invalidBodies = [
      "",
      "{not-json",
      "[]",
      JSON.stringify({}),
      JSON.stringify({ ticket: "short_123" }),
      JSON.stringify({ ticket: "a".repeat(129) }),
      JSON.stringify({ ticket: "valid_prefix_bad$char" }),
      JSON.stringify({ ticket: "valid_prefix/slash123" }),
      JSON.stringify({ ticket: 1234567890123456 }),
    ];

    for (const body of invalidBodies) {
      const res = await handleRequest(
        new Request(`${ORIGIN}/api/oauth/ticket`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body,
        }),
        { API_ORIGIN: UPSTREAM },
        { fetch: neverCalledFetch() }
      );
      assert.equal(res.status, 400, `body=${body} 应返回 400`);
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      assertSecurityHeaders(res);
      const json = await res.json();
      assert.equal(json.error, "invalid_ticket");
    }
  });

  it("仅转发 { ticket }、剥离凭据，并透传 200/400/404/410/429（强制 no-store）", async () => {
    for (const status of [200, 400, 404, 410, 429]) {
      let seenUrl = "";
      let seenBody = "";
      let seenHeaders = null;
      const upstreamPayload =
        status === 200
          ? { kind: "bind_success", bot_name: "ExampleBot", data: { github_login: "alice" } }
          : { error: `err_${status}`, message: "upstream status" };

      const res = await handleRequest(
        new Request(`${ORIGIN}/api/oauth/ticket`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            Cookie: "sid=leak",
            Authorization: "Bearer leak",
          },
          body: JSON.stringify({
            ticket: VALID_TICKET,
            injected: true,
            role: "admin",
          }),
        }),
        { API_ORIGIN: UPSTREAM },
        {
          fetch: async (url, init) => {
            seenUrl = url;
            seenBody = init.body;
            seenHeaders = new Headers(init.headers);
            assert.equal(init.redirect, "manual");
            return new Response(JSON.stringify(upstreamPayload), {
              status,
              headers: {
                "Content-Type": "application/json",
                "Cache-Control": "public, max-age=3600",
              },
            });
          },
        }
      );

      assert.equal(seenUrl, `${UPSTREAM}/api/oauth/result`);
      assert.equal(seenBody, JSON.stringify({ ticket: VALID_TICKET }));
      assert.equal(seenHeaders.get("Cookie"), null);
      assert.equal(seenHeaders.get("Authorization"), null);
      assert.equal(res.status, status);
      assert.equal(res.headers.get("Cache-Control"), "no-store");
      assertSecurityHeaders(res);
      assert.deepEqual(await res.json(), upstreamPayload);
    }
  });

  it("上游 5xx 或网络错误映射为 502 脱敏 JSON", async () => {
    const res500 = await handleRequest(
      new Request(`${ORIGIN}/api/oauth/ticket`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ticket: VALID_TICKET }),
      }),
      { API_ORIGIN: UPSTREAM },
      {
        fetch: async () => new Response("panic at sqlite.rs:42", { status: 500 }),
      }
    );
    assert.equal(res500.status, 502);
    assert.equal(res500.headers.get("Cache-Control"), "no-store");
    assertSecurityHeaders(res500);
    const body = await res500.json();
    assert.equal(body.error, "upstream_unavailable");
    assert.ok(!body.message.includes("sqlite.rs"));
  });
});

describe("兼容重定向与静态路由映射", () => {
  it("旧引导路径 302 跳转、仅保留白名单参数且剔除 demo", async () => {
    const res = await handleRequest(
      new Request(
        `${ORIGIN}/oauth/github/guide?state=st_09-AZ&mode=short_code&theme=dark&instant=1&demo=1&next=https://evil.test&evil=1`
      ),
      {},
      { fetch: neverCalledFetch() }
    );
    assert.equal(res.status, 302);
    assert.equal(
      res.headers.get("Location"),
      "/guide?state=st_09-AZ&mode=short_code&theme=dark&instant=1"
    );
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assertSecurityHeaders(res);

    const verifyRedirect = await handleRequest(
      new Request(
        `${ORIGIN}/oauth/github-verify/guide?state=st_ok-1&mode=direct&theme=light&demo=1`
      ),
      {},
      { fetch: neverCalledFetch() }
    );
    assert.equal(verifyRedirect.status, 302);
    assert.equal(
      verifyRedirect.headers.get("Location"),
      "/?state=st_ok-1&mode=direct&theme=light"
    );
    assert.equal(verifyRedirect.headers.get("Cache-Control"), "no-store");
    assertSecurityHeaders(verifyRedirect);

    const stripped = await handleRequest(
      new Request(
        `${ORIGIN}/oauth/github-verify/guide?state=bad/state&mode=hack&theme=purple&instant=2&demo=true`
      ),
      {},
      { fetch: neverCalledFetch() }
    );
    assert.equal(stripped.status, 302);
    assert.equal(stripped.headers.get("Location"), "/");
    assertSecurityHeaders(stripped);
  });

  it("静态页面映射、/verify-guide 直映首页、/gallery 返回 404 与缓存策略", async () => {
    const assets = createMockAssets({
      "/guide.html": {
        body: "<!doctype html><title>guide</title>",
        type: "text/html; charset=utf-8",
        setCookie: "unexpected=1",
      },
    });

    const cases = [
      ["/", "/index.html", "no-cache, must-revalidate"],
      ["/verify-guide", "/index.html", "no-cache, must-revalidate"],
      ["/verify-guide/", "/index.html", "no-cache, must-revalidate"],
      ["/verify-guide.html", "/index.html", "no-cache, must-revalidate"],
      ["/guide", "/guide.html", "no-cache, must-revalidate"],
      ["/result", "/result.html", "no-store"],
      ["/assets/theme.js", "/assets/theme.js", "public, max-age=300, must-revalidate"],
      ["/favicon.svg", "/favicon.svg", "public, max-age=300, must-revalidate"],
    ];

    for (const [reqPath, assetPath, expectedCache] of cases) {
      const res = await handleRequest(
        new Request(`${ORIGIN}${reqPath}`),
        { ASSETS: assets },
        { fetch: neverCalledFetch() }
      );
      assert.equal(res.status, 200, reqPath);
      assert.equal(res.headers.get("Cache-Control"), expectedCache, reqPath);
      assert.equal(res.headers.get("Set-Cookie"), null);
      assertSecurityHeaders(res);
      assert.equal(assets.requested.at(-1).path, assetPath);
    }

    for (const removedPath of ["/gallery", "/gallery/", "/gallery.html", "/no-such-page"]) {
      const notFound = await handleRequest(
        new Request(`${ORIGIN}${removedPath}`),
        { ASSETS: assets },
        { fetch: neverCalledFetch() }
      );
      assert.equal(notFound.status, 404, removedPath);
      assert.equal(notFound.headers.get("Cache-Control"), "no-store");
      assert.match(await notFound.text(), /404/);
      assertSecurityHeaders(notFound);
    }

    const traversal = await handleRequest(
      new Request(`${ORIGIN}/assets/..%2fwrangler.jsonc`),
      { ASSETS: assets },
      { fetch: neverCalledFetch() }
    );
    assert.equal(traversal.status, 404);
    assertSecurityHeaders(traversal);

    const unknownApi = await handleRequest(
      new Request(`${ORIGIN}/api/other`),
      { ASSETS: assets },
      { fetch: neverCalledFetch() }
    );
    assert.equal(unknownApi.status, 404);
    assert.equal((await unknownApi.json()).error, "not_found");
    assertSecurityHeaders(unknownApi);

    const badMethod = await handleRequest(
      new Request(`${ORIGIN}/guide`, { method: "DELETE" }),
      { ASSETS: assets },
      { fetch: neverCalledFetch() }
    );
    assert.equal(badMethod.status, 405);
    assert.equal(badMethod.headers.get("Allow"), "GET, HEAD");
    assertSecurityHeaders(badMethod);
  });
});
