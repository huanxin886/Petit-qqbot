/**
 * Hx-qqbot Cloudflare Workers 静态托管与最小化 OAuth API 代理。
 * 职责边界：仅暴露公开静态页、/healthz、/api/oauth/meta 与 /api/oauth/ticket，
 * 屏蔽管理端/文档/Webhook 路径，强制全响应安全头并剥离入站凭据。
 */

export const DEFAULT_API_ORIGIN = "https://bot.example.com";
export const MAX_TICKET_BODY_BYTES = 4096;
export const UPSTREAM_TIMEOUT_MS = 8000;

export const CSP_HEADER = [
  "default-src 'none'",
  "style-src 'self'",
  "script-src 'self'",
  "connect-src 'self'",
  "img-src 'self' data: https://avatars.githubusercontent.com",
  "font-src 'self' data:",
  "form-action 'self' https://bot.example.com https://github.com",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join("; ");

const TICKET_RE = /^[A-Za-z0-9_-]{16,128}$/;
const STATE_RE = /^[A-Za-z0-9_-]{1,160}$/;
const SAFE_ASSET_RE = /^\/assets\/[A-Za-z0-9._-]+$/;

const ALLOWED_MODES = new Set(["direct", "short_code"]);
const ALLOWED_THEMES = new Set(["light", "dark"]);
const PASSTHROUGH_TICKET_STATUS = new Set([200, 400, 404, 410, 429]);

const PAGE_ROUTES = new Map([
  ["/", "/index.html"],
  ["/index.html", "/index.html"],
  ["/verify-guide", "/index.html"],
  ["/verify-guide/", "/index.html"],
  ["/verify-guide.html", "/index.html"],
  ["/guide", "/guide.html"],
  ["/guide/", "/guide.html"],
  ["/guide.html", "/guide.html"],
  ["/result", "/result.html"],
  ["/result/", "/result.html"],
  ["/result.html", "/result.html"],
]);

const COMPAT_REDIRECTS = new Map([
  ["/oauth/github/guide", "/guide"],
  ["/oauth/github/guide/", "/guide"],
  ["/oauth/github-verify/guide", "/"],
  ["/oauth/github-verify/guide/", "/"],
]);

const CACHE_NO_STORE = "no-store";
const CACHE_META = "no-cache";
const CACHE_HTML = "no-cache, must-revalidate";
const CACHE_ASSET = "public, max-age=300, must-revalidate";

/** 为任意响应统一注入严格安全响应头，不信任上游或静态层的默认值。 */
export function applySecurityHeaders(headers, cacheControl) {
  headers.set("Content-Security-Policy", CSP_HEADER);
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set(
    "Permissions-Policy",
    "camera=(), microphone=(), geolocation=(), payment=()"
  );
  headers.set(
    "Strict-Transport-Security",
    "max-age=31536000; includeSubDomains"
  );
  if (cacheControl) {
    headers.set("Cache-Control", cacheControl);
  }
  return headers;
}

function jsonResponse(body, status, cacheControl = CACHE_NO_STORE, extraHeaders) {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  applySecurityHeaders(headers, cacheControl);
  return new Response(JSON.stringify(body), { status, headers });
}

function methodNotAllowed(allowed) {
  return jsonResponse(
    { error: "method_not_allowed", message: "不支持的请求方法。" },
    405,
    CACHE_NO_STORE,
    { Allow: allowed }
  );
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/** 归一化路径并检查是否命中禁止暴露给公网边缘层的敏感前缀。 */
function normalizePathForBlockCheck(rawPath) {
  let decoded = rawPath;
  try {
    decoded = decodeURIComponent(rawPath);
  } catch {
    return null;
  }
  return decoded.replace(/\/{2,}/g, "/").toLowerCase();
}

export function isBlockedPath(rawPathname) {
  const candidates = [
    rawPathname.replace(/\/{2,}/g, "/").toLowerCase(),
    normalizePathForBlockCheck(rawPathname),
  ];
  for (const path of candidates) {
    if (path === null) {
      return true;
    }
    if (
      path === "/admin" ||
      path.startsWith("/admin/") ||
      path === "/openapi.json" ||
      path === "/docs" ||
      path.startsWith("/docs/") ||
      path === "/webhook" ||
      path.startsWith("/webhook/")
    ) {
      return true;
    }
  }
  return false;
}

function resolveApiOrigin(env) {
  const raw =
    typeof env?.API_ORIGIN === "string" && env.API_ORIGIN.trim() !== ""
      ? env.API_ORIGIN.trim()
      : DEFAULT_API_ORIGIN;
  const parsed = new URL(raw);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Invalid API_ORIGIN protocol");
  }
  return parsed.origin;
}

/**
 * 流式读取请求体并严格限制最大字节数，防止 chunked 传输绕过 Content-Length。
 * 返回 `{ ok: true, text }` 或 `{ ok: false, status, error, message }`。
 */
async function readBoundedText(request, maxBytes) {
  const contentLengthHeader = request.headers.get("Content-Length");
  if (contentLengthHeader !== null) {
    const trimmed = contentLengthHeader.trim();
    if (!/^\d+$/.test(trimmed)) {
      return {
        ok: false,
        status: 400,
        error: "invalid_request",
        message: "无效的 Content-Length 请求头。",
      };
    }
    if (Number(trimmed) > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: "payload_too_large",
        message: "请求体超过 4096 字节限制。",
      };
    }
  }

  if (!request.body) {
    return {
      ok: false,
      status: 400,
      error: "invalid_ticket",
      message: "缺少有效的 ticket 参数。",
    };
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        return {
          ok: false,
          status: 413,
          error: "payload_too_large",
          message: "请求体超过 4096 字节限制。",
        };
      }
      chunks.push(value);
    }
  } catch {
    return {
      ok: false,
      status: 400,
      error: "invalid_request",
      message: "读取请求体失败。",
    };
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0) {
    return {
      ok: false,
      status: 400,
      error: "invalid_ticket",
      message: "缺少有效的 ticket 参数。",
    };
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(merged);
    return { ok: true, text };
  } catch {
    return {
      ok: false,
      status: 400,
      error: "invalid_request",
      message: "请求体必须为有效 UTF-8 编码。",
    };
  }
}

function isJsonContentType(headerValue) {
  if (!headerValue) {
    return false;
  }
  const mediaType = headerValue.split(";", 1)[0].trim().toLowerCase();
  return mediaType === "application/json";
}

function buildCompatRedirect(targetPath, searchParams) {
  const safe = new URLSearchParams();
  const state = searchParams.get("state");
  if (state !== null && STATE_RE.test(state)) {
    safe.set("state", state);
  }
  const mode = searchParams.get("mode");
  if (mode !== null && ALLOWED_MODES.has(mode)) {
    safe.set("mode", mode);
  }
  const theme = searchParams.get("theme");
  if (theme !== null && ALLOWED_THEMES.has(theme)) {
    safe.set("theme", theme);
  }
  if (searchParams.get("instant") === "1") {
    safe.set("instant", "1");
  }

  const query = safe.toString();
  const location = query ? `${targetPath}?${query}` : targetPath;
  const headers = new Headers({ Location: location });
  applySecurityHeaders(headers, CACHE_NO_STORE);
  return new Response(null, { status: 302, headers });
}

async function handleMetaProxy(request, env, fetchFn) {
  if (request.method !== "GET") {
    return methodNotAllowed("GET");
  }

  let apiOrigin;
  try {
    apiOrigin = resolveApiOrigin(env);
  } catch {
    return jsonResponse(
      { error: "upstream_unavailable", message: "服务元数据暂时不可用，请稍后重试。" },
      502
    );
  }

  let upstream;
  try {
    upstream = await fetchFn(`${apiOrigin}/api/oauth/meta`, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "manual",
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    return jsonResponse(
      { error: "upstream_unavailable", message: "服务元数据暂时不可用，请稍后重试。" },
      502
    );
  }

  if (upstream.status !== 200) {
    await upstream.body?.cancel().catch(() => {});
    return jsonResponse(
      { error: "upstream_unavailable", message: "服务元数据暂时不可用，请稍后重试。" },
      502
    );
  }

  try {
    const payload = await upstream.json();
    if (!isPlainObject(payload)) {
      throw new Error("Non-object meta JSON");
    }
    return jsonResponse(payload, 200, CACHE_META);
  } catch {
    return jsonResponse(
      { error: "upstream_unavailable", message: "服务元数据暂时不可用，请稍后重试。" },
      502
    );
  }
}

async function handleTicketProxy(request, env, fetchFn) {
  if (request.method !== "POST") {
    return methodNotAllowed("POST");
  }

  if (!isJsonContentType(request.headers.get("Content-Type"))) {
    return jsonResponse(
      { error: "unsupported_media_type", message: "Content-Type 必须为 application/json。" },
      415
    );
  }

  const readResult = await readBoundedText(request, MAX_TICKET_BODY_BYTES);
  if (!readResult.ok) {
    return jsonResponse(
      { error: readResult.error, message: readResult.message },
      readResult.status
    );
  }

  let parsed;
  try {
    parsed = JSON.parse(readResult.text);
  } catch {
    return jsonResponse(
      { error: "invalid_ticket", message: "请求体不是有效的 JSON。" },
      400
    );
  }

  if (
    !isPlainObject(parsed) ||
    typeof parsed.ticket !== "string" ||
    !TICKET_RE.test(parsed.ticket)
  ) {
    return jsonResponse(
      { error: "invalid_ticket", message: "ticket 格式无效，请重新发起授权。" },
      400
    );
  }

  let apiOrigin;
  try {
    apiOrigin = resolveApiOrigin(env);
  } catch {
    return jsonResponse(
      { error: "upstream_unavailable", message: "校验服务暂时不可用，请稍后重试。" },
      502
    );
  }

  let upstream;
  try {
    upstream = await fetchFn(`${apiOrigin}/api/oauth/result`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      // 仅转发白名单字段 ticket，丢弃客户端附带的任何多余属性。
      body: JSON.stringify({ ticket: parsed.ticket }),
      redirect: "manual",
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    return jsonResponse(
      { error: "upstream_unavailable", message: "校验服务暂时不可用，请稍后重试。" },
      502
    );
  }

  if (!PASSTHROUGH_TICKET_STATUS.has(upstream.status)) {
    await upstream.body?.cancel().catch(() => {});
    return jsonResponse(
      { error: "upstream_unavailable", message: "校验服务暂时不可用，请稍后重试。" },
      502
    );
  }

  try {
    const payload = await upstream.json();
    if (!isPlainObject(payload)) {
      throw new Error("Non-object upstream ticket JSON");
    }
    return jsonResponse(payload, upstream.status, CACHE_NO_STORE);
  } catch {
    return jsonResponse(
      { error: "upstream_unavailable", message: "校验服务暂时不可用，请稍后重试。" },
      502
    );
  }
}

async function fetchStaticAsset(env, origin, assetPath, method) {
  if (!env?.ASSETS || typeof env.ASSETS.fetch !== "function") {
    return null;
  }
  const assetUrl = new URL(assetPath, origin);
  return env.ASSETS.fetch(new Request(assetUrl.toString(), { method }));
}

function wrapAssetResponse(upstream, status, cacheControl) {
  const headers = new Headers(upstream.headers);
  // 避免透传可能引发困惑的代理缓存头。
  headers.delete("Set-Cookie");
  applySecurityHeaders(headers, cacheControl);
  return new Response(upstream.body, {
    status,
    statusText: upstream.statusText,
    headers,
  });
}

async function serveNotFoundPage(env, origin, method) {
  const fallback = await fetchStaticAsset(env, origin, "/404.html", method);
  if (fallback && fallback.ok) {
    return wrapAssetResponse(fallback, 404, CACHE_NO_STORE);
  }
  const headers = new Headers({ "Content-Type": "text/plain; charset=utf-8" });
  applySecurityHeaders(headers, CACHE_NO_STORE);
  return new Response(method === "HEAD" ? null : "404 Not Found", {
    status: 404,
    headers,
  });
}

function isSafeStaticAssetPath(pathname) {
  if (pathname === "/favicon.svg") {
    return true;
  }
  if (!SAFE_ASSET_RE.test(pathname)) {
    return false;
  }
  return !pathname.includes("..");
}

export async function handleRequest(request, env = {}, deps = {}) {
  const fetchFn = deps.fetch ?? globalThis.fetch;
  const url = new URL(request.url);
  const { pathname } = url;

  if (isBlockedPath(pathname)) {
    return jsonResponse({ error: "not_found", message: "Not found" }, 404);
  }

  if (pathname === "/healthz") {
    if (request.method !== "GET") {
      return methodNotAllowed("GET");
    }
    return jsonResponse({ status: "ok", service: "hx-qqbot-web" }, 200);
  }

  if (pathname === "/api/oauth/meta") {
    return handleMetaProxy(request, env, fetchFn);
  }

  if (pathname === "/api/oauth/ticket") {
    return handleTicketProxy(request, env, fetchFn);
  }

  const compatTarget = COMPAT_REDIRECTS.get(pathname);
  if (compatTarget) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return methodNotAllowed("GET, HEAD");
    }
    return buildCompatRedirect(compatTarget, url.searchParams);
  }

  if (pathname.startsWith("/api/")) {
    return jsonResponse({ error: "not_found", message: "Not found" }, 404);
  }

  if (request.method !== "GET" && request.method !== "HEAD") {
    return methodNotAllowed("GET, HEAD");
  }

  const mappedPage = PAGE_ROUTES.get(pathname);
  if (mappedPage) {
    const asset = await fetchStaticAsset(env, url.origin, mappedPage, request.method);
    if (asset && asset.status !== 404) {
      const cache = mappedPage === "/result.html" ? CACHE_NO_STORE : CACHE_HTML;
      return wrapAssetResponse(asset, asset.status, cache);
    }
    return serveNotFoundPage(env, url.origin, request.method);
  }

  if (isSafeStaticAssetPath(pathname)) {
    const asset = await fetchStaticAsset(env, url.origin, pathname, request.method);
    if (asset && asset.status !== 404) {
      return wrapAssetResponse(asset, asset.status, CACHE_ASSET);
    }
  }

  return serveNotFoundPage(env, url.origin, request.method);
}

export default {
  fetch(request, env) {
    return handleRequest(request, env);
  },
};
