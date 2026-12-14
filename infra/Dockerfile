# syntax=docker/dockerfile:1.7
# Petit-qqbot 多阶段容器镜像（内联 crates/kastron，开箱直接构建，无需外部 context）
#
# 构建示例：
#   Slim 镜像（仅 Rust 宿主 + CLI + github 插件）：
#     docker build -f infra/Dockerfile --target slim -t petit-qqbot:slim .
#
#   With-Python 镜像（额外包含 Python 3 + hx-qqbot-sdk + petit-planet 星布喵小助手 + utility-py）：
#     docker build -f infra/Dockerfile --target with-python -t petit-qqbot:with-python .
#
#   国内网络可按需传入加速镜像：
#     --build-arg APT_MIRROR=mirrors.aliyun.com \
#     --build-arg PIP_INDEX_URL=https://mirrors.aliyun.com/pypi/simple/

# 要求 Rust >= 1.85（支持 Edition 2024）；使用 bookworm 完整版以提供 gcc 编译 bundled sqlite3 与 ring
FROM rust:1.88-bookworm AS builder

ARG CARGO_BUILD_JOBS=4

ENV CARGO_INCREMENTAL=0 \
    CARGO_TERM_COLOR=always \
    CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}

WORKDIR /src/Petit-qqbot

# 仅复制 Rust 工作区源码（含内联 crates/kastron），避免修改 Python 插件/SDK 破坏 Rust 编译缓存
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY plugins/github ./plugins/github

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/Petit-qqbot/target \
    cargo build --release \
      --bin hx-qqbot-host \
      --bin hx-qqbot-cli \
      --bin hx-plugin-github \
    && mkdir -p /out/bin /out/plugins/github \
    && cp target/release/hx-qqbot-host /out/bin/hx-qqbot-host \
    && cp target/release/hx-qqbot-cli /out/bin/hx-qqbot-cli \
    && cp target/release/hx-plugin-github /out/plugins/github/hx-plugin-github \
    && cp plugins/github/plugin.toml /out/plugins/github/plugin.toml \
    && cp plugins/github/gh_card_renderer.py /out/plugins/github/gh_card_renderer.py

# =============================================================================
# 基础运行时层：把系统包与字体前置，避免业务代码改动导致重复拉取 APT/字体
# =============================================================================
FROM debian:bookworm-slim AS slim-base

ARG APT_MIRROR=""

RUN if [ -n "$APT_MIRROR" ] && [ -f /etc/apt/sources.list.d/debian.sources ]; then \
      sed -i "s|deb.debian.org|${APT_MIRROR}|g" /etc/apt/sources.list.d/debian.sources; \
    fi \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 qqbot \
    && useradd --system --uid 10001 --gid qqbot --home-dir /app --shell /usr/sbin/nologin qqbot \
    && mkdir -p /app/config /app/data/plugins /app/data/media /app/tmp \
    && chown -R qqbot:qqbot /app

WORKDIR /app

ENV RUST_LOG=info \
    TZ=Asia/Shanghai

# =============================================================================
# Target 1: slim（默认生产精简镜像：仅 Rust 宿主、CLI 与内置 github Sidecar）
# =============================================================================
FROM slim-base AS slim

COPY --from=builder /out/bin/hx-qqbot-host /usr/local/bin/hx-qqbot-host
COPY --from=builder /out/bin/hx-qqbot-cli /usr/local/bin/hx-qqbot-cli
COPY --from=builder /out/plugins/github /app/plugins/github

# 同时在 /usr/local/bin 暴露软链，确保无论 supervisor 按插件目录还是 PATH 查找都能命中
RUN ln -sf /app/plugins/github/hx-plugin-github /usr/local/bin/hx-plugin-github \
    && chown -R qqbot:qqbot /app/plugins/github

USER qqbot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8080/health"]

ENTRYPOINT ["hx-qqbot-host"]
CMD ["--config", "/app/config/bot.toml"]

# =============================================================================
# Python 运行时基础层（与 Rust 二进制解耦，长期命中 BuildKit 缓存）
# =============================================================================
FROM slim-base AS python-base

ARG INSTALL_PILLOW=true
ARG INSTALL_CJK_FONTS=true
ARG PIP_INDEX_URL=""

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-venv python3-pip \
    && if [ "$INSTALL_CJK_FONTS" = "true" ]; then \
         apt-get install -y --no-install-recommends fonts-noto-cjk; \
       fi \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/venv \
    && if [ -n "$PIP_INDEX_URL" ]; then \
         /opt/venv/bin/pip install --no-cache-dir -i "$PIP_INDEX_URL" --upgrade pip "segno>=1.6"; \
       else \
         /opt/venv/bin/pip install --no-cache-dir --upgrade pip "segno>=1.6"; \
       fi \
    && if [ "$INSTALL_PILLOW" = "true" ]; then \
         if [ -n "$PIP_INDEX_URL" ]; then \
           /opt/venv/bin/pip install --no-cache-dir -i "$PIP_INDEX_URL" "pillow>=10.0"; \
         else \
           /opt/venv/bin/pip install --no-cache-dir "pillow>=10.0"; \
         fi; \
       fi \
    # bot-supervisor 启动子进程时会执行 env_clear()；通过 exec 包装器保持 argv[0] 指向 /opt/venv/bin/python，
    # 使 CPython 自动读取 /opt/venv/pyvenv.cfg 并加载 hx_qqbot_sdk（普通软链会丢失 venv 上下文）
    && printf '#!/bin/sh\nexec /opt/venv/bin/python "$@"\n' > /usr/local/bin/python \
    && printf '#!/bin/sh\nexec /opt/venv/bin/python3 "$@"\n' > /usr/local/bin/python3 \
    && chmod 0755 /usr/local/bin/python /usr/local/bin/python3

# =============================================================================
# Target 2: with-python（增量集成 Python 3 运行时、hx-qqbot-sdk、utility-py 与 petit-planet）
# =============================================================================
FROM python-base AS with-python

ARG PIP_INDEX_URL=""

COPY --from=builder /out/bin/hx-qqbot-host /usr/local/bin/hx-qqbot-host
COPY --from=builder /out/bin/hx-qqbot-cli /usr/local/bin/hx-qqbot-cli
COPY --from=builder /out/plugins/github /app/plugins/github

COPY sdks/python /opt/hx-qqbot-sdk
COPY plugins/utility-py /app/plugins/utility-py
COPY plugins/petit-planet /app/plugins/petit-planet

RUN ln -sf /app/plugins/github/hx-plugin-github /usr/local/bin/hx-plugin-github \
    && if [ -n "$PIP_INDEX_URL" ]; then \
         /opt/venv/bin/pip install --no-cache-dir -i "$PIP_INDEX_URL" /opt/hx-qqbot-sdk; \
       else \
         /opt/venv/bin/pip install --no-cache-dir /opt/hx-qqbot-sdk; \
       fi \
    && rm -rf /opt/hx-qqbot-sdk /app/plugins/utility-py/tests /app/plugins/utility-py/__pycache__ /app/plugins/petit-planet/tests /app/plugins/petit-planet/__pycache__ \
    && chown -R qqbot:qqbot /app/plugins /opt/venv

ENV PATH="/opt/venv/bin:/usr/local/bin:/usr/bin:/bin" \
    PYTHONDONTWRITEBYTECODE=1

USER qqbot
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8080/health"]

ENTRYPOINT ["hx-qqbot-host"]
CMD ["--config", "/app/config/bot.toml"]
