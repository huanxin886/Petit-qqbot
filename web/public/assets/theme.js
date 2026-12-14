/* 零闪烁主题初始化、镜面微光与安全 DOM/URL 工具（纯 DOM API 构建节点） */
(function () {
  "use strict";

  var THEME_KEY = "hx_qqbot_theme";
  var SVG_NS = "http://www.w3.org/2000/svg";
  var STATE_RE = /^[A-Za-z0-9_-]{1,160}$/;
  var TICKET_RE = /^[A-Za-z0-9_-]{16,128}$/;
  var REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
  var root = document.documentElement;
  var params = new URLSearchParams(window.location.search);

  function safeGetStorage(key) {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function safeSetStorage(key, value) {
    try {
      window.localStorage.setItem(key, value);
    } catch {
      // 无痕模式或禁用存储时静默降级。
    }
  }

  var urlTheme = params.get("theme");
  var savedTheme = safeGetStorage(THEME_KEY);
  var prefersDark =
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-color-scheme: dark)").matches;

  if (urlTheme === "dark" || urlTheme === "light") {
    root.setAttribute("data-theme", urlTheme);
  } else if (savedTheme === "dark" || savedTheme === "light") {
    root.setAttribute("data-theme", savedTheme);
  } else {
    root.setAttribute("data-theme", prefersDark ? "dark" : "light");
  }

  if (params.get("instant") === "1") {
    root.setAttribute("data-instant", "true");
  }

  function el(tag, opts) {
    var node = document.createElement(tag);
    if (opts) {
      if (opts.className) node.className = opts.className;
      if (opts.text !== undefined && opts.text !== null) {
        node.textContent = String(opts.text);
      }
      if (opts.id) node.id = opts.id;
      if (opts.type) node.type = opts.type;
      if (opts.href) node.setAttribute("href", opts.href);
      if (opts.target) node.setAttribute("target", opts.target);
      if (opts.rel) node.setAttribute("rel", opts.rel);
      if (opts.title) node.setAttribute("title", opts.title);
      if (opts.attrs) {
        var keys = Object.keys(opts.attrs);
        for (var i = 0; i < keys.length; i++) {
          var k = keys[i];
          var v = opts.attrs[k];
          if (v !== undefined && v !== null) {
            node.setAttribute(k, String(v));
          }
        }
      }
      if (opts.dataset) {
        var dkeys = Object.keys(opts.dataset);
        for (var j = 0; j < dkeys.length; j++) {
          node.dataset[dkeys[j]] = String(opts.dataset[dkeys[j]]);
        }
      }
    }
    for (var c = 2; c < arguments.length; c++) {
      var child = arguments[c];
      if (child === null || child === undefined || child === false) continue;
      if (Array.isArray(child)) {
        for (var m = 0; m < child.length; m++) {
          if (child[m]) node.appendChild(child[m]);
        }
      } else if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  }

  function svgEl(tag, attrs) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      var keys = Object.keys(attrs);
      for (var i = 0; i < keys.length; i++) {
        node.setAttribute(keys[i], String(attrs[keys[i]]));
      }
    }
    for (var c = 2; c < arguments.length; c++) {
      if (arguments[c]) node.appendChild(arguments[c]);
    }
    return node;
  }

  function isValidState(value) {
    return typeof value === "string" && STATE_RE.test(value);
  }

  function isValidTicket(value) {
    return typeof value === "string" && TICKET_RE.test(value);
  }

  /** 仅允许官方后端域名或本地回环地址作为 OAuth start 跳转目标。 */
  function isSafeStartUrl(raw) {
    if (typeof raw !== "string" || raw.trim() === "") return false;
    try {
      var parsed = new URL(raw);
      if (parsed.username || parsed.password) return false;
      if (parsed.origin === "https://bot.example.com") return true;
      if (
        parsed.protocol === "http:" &&
        (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")
      ) {
        return true;
      }
      return false;
    } catch {
      return false;
    }
  }

  /** 仅允许 GitHub 官方头像域，阻断任意外链追踪或协议注入。 */
  function isSafeAvatarUrl(raw) {
    if (typeof raw !== "string" || raw.trim() === "") return false;
    try {
      var parsed = new URL(raw);
      if (parsed.username || parsed.password) return false;
      return parsed.origin === "https://avatars.githubusercontent.com";
    } catch {
      return false;
    }
  }

  function isSafeRepoSlug(slug) {
    if (typeof slug !== "string" || !REPO_SLUG_RE.test(slug)) return false;
    var parts = slug.split("/");
    return (
      parts.length === 2 &&
      parts[0] !== "." &&
      parts[0] !== ".." &&
      parts[1] !== "." &&
      parts[1] !== ".."
    );
  }

  function createInitialSvg(label) {
    var text = typeof label === "string" ? label.trim() : "";
    var initial = text ? text.charAt(0).toUpperCase() : "?";
    return svgEl(
      "svg",
      { viewBox: "0 0 32 32", "aria-hidden": "true" },
      svgEl("rect", { width: "32", height: "32", rx: "16", fill: "currentColor", opacity: "0.08" }),
      (function () {
        var t = svgEl("text", {
          x: "16",
          y: "16",
          "text-anchor": "middle",
          "dominant-baseline": "central",
          fill: "currentColor",
          "font-size": "13",
          "font-weight": "600",
        });
        t.textContent = initial;
        return t;
      })()
    );
  }

  function createAvatarNode(avatarUrl, label, large) {
    var box = el("span", { className: large ? "avatar avatar-lg" : "avatar" });
    var fallbackLabel = label || "G";
    if (isSafeAvatarUrl(avatarUrl)) {
      var img = document.createElement("img");
      img.alt = fallbackLabel;
      img.referrerPolicy = "no-referrer";
      img.decoding = "async";
      img.src = avatarUrl;
      img.addEventListener("error", function () {
        box.textContent = "";
        box.appendChild(createInitialSvg(fallbackLabel));
      });
      box.appendChild(img);
    } else {
      box.appendChild(createInitialSvg(fallbackLabel));
    }
    return box;
  }

  function createCopyIconSpan() {
    var copySvg = svgEl(
      "svg",
      {
        class: "ic-copy",
        viewBox: "0 0 24 24",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": "1.9",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
        "aria-hidden": "true",
      },
      svgEl("rect", { x: "9", y: "9", width: "13", height: "13", rx: "2.5" }),
      svgEl("path", { d: "M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" })
    );
    var checkSvg = svgEl(
      "svg",
      {
        class: "ic-check",
        viewBox: "0 0 24 24",
        fill: "none",
        stroke: "currentColor",
        "stroke-width": "2.2",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
        "aria-hidden": "true",
      },
      svgEl("polyline", { points: "20 6 9 17 4 12" })
    );
    return el("span", { className: "btn-icon" }, copySvg, checkSvg);
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      return navigator.clipboard.writeText(text).then(
        function () {
          return true;
        },
        function () {
          return legacyCopy(text);
        }
      );
    }
    return Promise.resolve(legacyCopy(text));
  }

  function legacyCopy(text) {
    try {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "hidden";
      document.body.appendChild(ta);
      ta.classList.remove("hidden");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      ta.select();
      var ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return Boolean(ok);
    } catch {
      return false;
    }
  }

  function flashCopied(button, labelNode, doneLabel, resetLabel) {
    if (!button) return;
    button.classList.add("copied");
    if (labelNode) labelNode.textContent = doneLabel;
    if (button._copyTimer) window.clearTimeout(button._copyTimer);
    button._copyTimer = window.setTimeout(function () {
      button.classList.remove("copied");
      if (labelNode) labelNode.textContent = resetLabel;
    }, 1800);
  }

  function applyBotName(botName) {
    var name =
      typeof botName === "string" && botName.trim() !== ""
        ? botName.trim().slice(0, 32)
        : "ExampleBot";
    var mark = name.slice(0, 2);
    var nameNodes = document.querySelectorAll("[data-bot-name]");
    for (var i = 0; i < nameNodes.length; i++) {
      nameNodes[i].textContent = name;
    }
    var markNodes = document.querySelectorAll("[data-bot-mark]");
    for (var j = 0; j < markNodes.length; j++) {
      markNodes[j].textContent = mark;
    }
    return name;
  }

  function formatTime(iso) {
    if (typeof iso !== "string" || iso.trim() === "") return "";
    var d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso.slice(0, 19);
    var pad = function (n) {
      return String(n).padStart(2, "0");
    };
    return (
      d.getFullYear() +
      "-" +
      pad(d.getMonth() + 1) +
      "-" +
      pad(d.getDate()) +
      " " +
      pad(d.getHours()) +
      ":" +
      pad(d.getMinutes())
    );
  }

  function prefersReducedMotion() {
    if (root.getAttribute("data-instant") === "true") return true;
    return (
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function fetchMeta() {
    var controller = typeof AbortController === "function" ? new AbortController() : null;
    var timer = controller
      ? window.setTimeout(function () {
          controller.abort();
        }, 8000)
      : null;

    return window
      .fetch("/api/oauth/meta", {
        method: "GET",
        headers: { Accept: "application/json" },
        cache: "no-cache",
        signal: controller ? controller.signal : undefined,
      })
      .then(function (res) {
        if (!res.ok) return null;
        return res.json();
      })
      .then(function (data) {
        return data && typeof data === "object" && !Array.isArray(data) ? data : null;
      })
      .catch(function () {
        return null;
      })
      .finally(function () {
        if (timer) window.clearTimeout(timer);
      });
  }

  function bindThemeToggle() {
    var btn = document.getElementById("theme-toggle");
    if (!btn) return;
    btn.addEventListener("click", function () {
      var next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      safeSetStorage(THEME_KEY, next);
      btn.setAttribute("aria-label", next === "dark" ? "切换为浅色主题" : "切换为深色主题");
    });

    if (typeof window.matchMedia === "function" && !urlTheme && !savedTheme) {
      var mq = window.matchMedia("(prefers-color-scheme: dark)");
      var onChange = function (e) {
        if (!safeGetStorage(THEME_KEY)) {
          root.setAttribute("data-theme", e.matches ? "dark" : "light");
        }
      };
      if (typeof mq.addEventListener === "function") {
        mq.addEventListener("change", onChange);
      }
    }
  }

  function bindGlassSheen() {
    if (
      typeof window.matchMedia === "function" &&
      !window.matchMedia("(hover: hover) and (pointer: fine)").matches
    ) {
      return;
    }
    var cards = document.querySelectorAll(".glass-card");
    for (var i = 0; i < cards.length; i++) {
      (function (card) {
        if (!card.querySelector(".glass-sheen")) return;
        card.addEventListener("pointermove", function (e) {
          var rect = card.getBoundingClientRect();
          card.style.setProperty("--mx", e.clientX - rect.left + "px");
          card.style.setProperty("--my", e.clientY - rect.top + "px");
          card.classList.add("has-pointer");
        });
        card.addEventListener("pointerleave", function () {
          card.classList.remove("has-pointer");
        });
      })(cards[i]);
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindThemeToggle();
    bindGlassSheen();
  });

  window.HxWeb = {
    el: el,
    svgEl: svgEl,
    isValidState: isValidState,
    isValidTicket: isValidTicket,
    isSafeStartUrl: isSafeStartUrl,
    isSafeAvatarUrl: isSafeAvatarUrl,
    isSafeRepoSlug: isSafeRepoSlug,
    createInitialSvg: createInitialSvg,
    createAvatarNode: createAvatarNode,
    createCopyIconSpan: createCopyIconSpan,
    copyText: copyText,
    flashCopied: flashCopied,
    applyBotName: applyBotName,
    formatTime: formatTime,
    prefersReducedMotion: prefersReducedMotion,
    fetchMeta: fetchMeta,
  };
})();
