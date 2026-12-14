/**
 * 零依赖静态安全与卫生校验脚本：
 * 1. 所有 .js/.mjs 语法检查（node --check）
 * 2. 全仓文本文件 UTF-8 无 BOM、LF 换行、单文件 <= 600 行
 * 3. public/*.html 零内联 <script>/<style>/style=/on*=/外部 CDN URL
 * 4. 源码 JS 零危险 DOM/eval sink
 * 5. wrangler.jsonc JSONC/JSON 可解析校验
 */
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = resolve(fileURLToPath(new URL("..", import.meta.url)));
const MAX_LINES = 600;
const SKIP_DIRS = new Set([".git", ".wrangler", "node_modules"]);
const decoder = new TextDecoder("utf-8", { fatal: true });

const DANGEROUS_SINK_RE = new RegExp(
  "\\b(" +
    ["innerHTML", "outerHTML", "insertAdjacentHTML", "document\\.write", "eval"].join("|") +
    ")\\b|new\\s+Function\\b"
);

function walk(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name)) {
        walk(join(dir, entry.name), out);
      }
    } else if (entry.isFile()) {
      out.push(join(dir, entry.name));
    }
  }
  return out;
}

/** 剥离 JSONC 字符串外的行注释、块注释与尾逗号后用 JSON.parse 校验。 */
function parseJsonc(raw) {
  let out = "";
  let inString = false;
  let escaped = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    const next = raw[i + 1];
    if (inString) {
      out += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
    } else if (ch === "/" && next === "/") {
      i += 2;
      while (i < raw.length && raw[i] !== "\n") i += 1;
      if (i < raw.length) out += "\n";
    } else if (ch === "/" && next === "*") {
      i += 2;
      while (i < raw.length && !(raw[i] === "*" && raw[i + 1] === "/")) i += 1;
      i += 1;
    } else {
      out += ch;
    }
  }
  return JSON.parse(out.replace(/,\s*([}\]])/g, "$1"));
}

function countLines(text) {
  if (text.length === 0) return 0;
  const parts = text.split("\n");
  return text.endsWith("\n") ? parts.length - 1 : parts.length;
}

const files = walk(ROOT).sort();
const errors = [];
const lineReport = [];
let checkedScripts = 0;

for (const abs of files) {
  const rel = relative(ROOT, abs).replaceAll("\\", "/");
  const bytes = readFileSync(abs);

  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    errors.push(`${rel}: 存在 UTF-8 BOM`);
  }

  let text;
  try {
    text = decoder.decode(bytes);
  } catch {
    errors.push(`${rel}: 不是合法的 UTF-8 文件`);
    continue;
  }

  if (text.includes("\r")) {
    errors.push(`${rel}: 包含 CRLF (\\r) 换行符`);
  }

  const lines = countLines(text);
  lineReport.push({ rel, lines });
  if (lines > MAX_LINES) {
    errors.push(`${rel}: 行数 ${lines} 超过上限 ${MAX_LINES}`);
  }

  const ext = extname(abs).toLowerCase();
  if (ext === ".js" || ext === ".mjs") {
    try {
      execFileSync(process.execPath, ["--check", abs], { stdio: "pipe" });
      checkedScripts += 1;
    } catch (err) {
      const detail = err.stderr ? err.stderr.toString("utf8").trim() : err.message;
      errors.push(`${rel}: 语法检查失败: ${detail}`);
    }

    if (rel.startsWith("public/assets/") || rel.startsWith("src/")) {
      const match = text.match(DANGEROUS_SINK_RE);
      if (match) {
        errors.push(`${rel}: 检测到危险 DOM/eval 调用 (${match[0]})`);
      }
      if (/\bsetAttribute\s*\(\s*["']style["']/i.test(text) || /\.cssText\b/.test(text)) {
        errors.push(`${rel}: 禁止写入内联 style 属性或 cssText`);
      }
    }
  }

  if (rel.startsWith("public/") && ext === ".html") {
    if (/<style\b/i.test(text)) errors.push(`${rel}: 禁止内联 <style> 标签`);
    if (/\sstyle\s*=/i.test(text)) errors.push(`${rel}: 禁止内联 style= 属性`);
    if (/\son[a-z]+\s*=/i.test(text)) errors.push(`${rel}: 禁止内联 on*= 事件属性`);
    if (/https?:\/\//i.test(text)) errors.push(`${rel}: 禁止外部 http(s):// 资源链接`);

    const scriptRe = /<script([^>]*)>([\s\S]*?)<\/script>/gi;
    for (const m of text.matchAll(scriptRe)) {
      const attrs = m[1] || "";
      const body = (m[2] || "").trim();
      if (!/\bsrc\s*=/i.test(attrs) || body.length > 0) {
        errors.push(`${rel}: 禁止内联 <script> 脚本`);
      }
    }
  }
}

try {
  const wranglerRaw = readFileSync(join(ROOT, "wrangler.jsonc"), "utf8");
  const cfg = parseJsonc(wranglerRaw);
  if (!cfg || typeof cfg !== "object" || cfg.name !== "hx-qqbot-web") {
    errors.push("wrangler.jsonc: 缺少有效的 name=\"hx-qqbot-web\"");
  }
  if (cfg?.assets?.html_handling !== "none") {
    errors.push("wrangler.jsonc: assets.html_handling 必须为 \"none\"");
  }
  if (cfg?.assets?.run_worker_first !== true) {
    errors.push("wrangler.jsonc: assets.run_worker_first 必须为 true");
  }
} catch (err) {
  errors.push(`wrangler.jsonc: 解析失败: ${err.message}`);
}

for (const item of lineReport) {
  console.log(`${String(item.lines).padStart(4)}  ${item.rel}`);
}
console.log(
  `CHECK_SUMMARY files=${files.length} scripts=${checkedScripts} errors=${errors.length}`
);

if (errors.length > 0) {
  for (const e of errors) {
    console.error(`ERROR: ${e}`);
  }
  process.exit(1);
}
