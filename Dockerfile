# syntax=docker/dockerfile:1
#
# PrivWA / PrivWa — private WhatsApp protocol server
# Created by ShellTear
#
# Build context: repository root.
#   docker build -t privwa:local .
# or:
#   docker compose up -d --build

############################
# Stage 1: Nim codec (Linux)
############################
FROM debian:bookworm-slim AS codec

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl xz-utils build-essential git \
      libsodium-dev libssl-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

ARG NIM_VERSION=2.4.4
RUN curl -fsSL "https://nim-lang.org/download/nim-${NIM_VERSION}.tar.xz" -o /tmp/nim.tar.xz \
 && tar -xJf /tmp/nim.tar.xz -C /opt \
 && rm -f /tmp/nim.tar.xz \
 && cd "/opt/nim-${NIM_VERSION}" \
 && curl -fsSL "https://raw.githubusercontent.com/nim-lang/Nim/v${NIM_VERSION}/config/build_config.txt" \
      -o config/build_config.txt \
 && sh build_all.sh

COPY nim_codec/protocol /src/nim_client/src/protocol
COPY nim_codec/crypto /src/nim_client/src/crypto
COPY nim_codec/store /src/nim_client/src/store
COPY codec_src /src/wa_server/codec_src

WORKDIR /src/wa_server
RUN "/opt/nim-${NIM_VERSION}/bin/nim" c -d:release --mm:arc \
      --path:../nim_client/src/protocol \
      --path:../nim_client/src/crypto \
      --passL:"-lsodium -lcrypto -lz" \
      -o:/out/nim_codec codec_src/wa_codec.nim \
 && chmod +x /out/nim_codec

############################
# Stage 2: Elixir release
############################
FROM hexpm/elixir:1.20.5-erlang-29.2.1-debian-bookworm-20261218 AS build

ENV MIX_ENV=prod

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential git ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN mix local.hex --force && mix local.rebar --force

# Dependencies first (cached unless mix.exs / mix.lock change).
COPY mix.exs mix.lock ./
RUN mix deps.get --only prod
RUN mix deps.compile

COPY config ./config
COPY lib ./lib
COPY priv ./priv
COPY assets ./assets
COPY codec_src ./codec_src
COPY --from=codec /out/nim_codec ./priv/bin/nim_codec
RUN chmod +x ./priv/bin/nim_codec

# The dashboard CSS and JS are not in git, so build them here. This has to run
# after compiling, because Tailwind reads files the compiler generates.
RUN mix compile

# `mix tailwind.install` cannot download from GitHub: it rejects GitHub's longer
# certificate chain. Put the binary where it looks for it instead. Keep the
# version in step with config/config.exs.
ARG TAILWIND_VERSION=4.3.3
RUN case "$(dpkg --print-architecture)" in arm64) arch=arm64 ;; *) arch=x64 ;; esac \
 && curl -fsSL "https://github.com/tailwindlabs/tailwindcss/releases/download/v${TAILWIND_VERSION}/tailwindcss-linux-${arch}" \
      -o "_build/tailwind-linux-${arch}-${TAILWIND_VERSION}" \
 && chmod +x "_build/tailwind-linux-${arch}-${TAILWIND_VERSION}"
RUN mix assets.setup \
 && mix tailwind privwa --minify \
 && mix esbuild privwa --minify \
 && test -s priv/static/assets/css/app.css \
 && test -s priv/static/assets/js/app.js
RUN mix release

############################
# Stage 3: runtime
############################
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl libsodium23 libssl3 zlib1g libstdc++6 tini openssh-client openssl \
      python3 default-jre-headless zipalign apksigner \
 && rm -rf /var/lib/apt/lists/*

# Apktool (Java jar, arch-independent) used to patch user-uploaded stock APKs
# inside the container. NO WhatsApp APK or WA client code is bundled in image.
ARG APKTOOL_VERSION=3.0.3
RUN mkdir -p /opt/apktool \
 && curl -fsSL "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" \
      -o /opt/apktool/apktool.jar \
 && printf '#!/bin/sh\nexec /usr/bin/java -jar /opt/apktool/apktool.jar "$@"\n' > /usr/local/bin/apktool \
 && chmod +x /usr/local/bin/apktool

ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    MIX_ENV=prod \
    PHX_SERVER=true

WORKDIR /app
COPY --from=build /app/_build/prod/rel/privwa ./
COPY --from=build /app/priv/certs /app/certs

# APK patcher script + prebuilt compiled patch payloads only (no WhatsApp APK / WA client code).
# WA Web connector shim is also in priv/web_shim (bundled in OTP priv) and web_shim/.
COPY apk_patcher ./apk_patcher
COPY web_shim/connect_private_server.js ./web_shim/connect_private_server.js

RUN mkdir -p /app/data /app/apk_patcher/keystore

# Defaults for container networking: one mux port (7000) carries TLS, plain
# HTTP and the raw mobile Noise transport. Override via environment / compose.
ENV WA_DATA_DIR=/app/data \
    WA_CERTS_DIR=/app/certs \
    WA_BIND_IP=0.0.0.0 \
    WA_HTTP_PORT=4000 \
    WA_HTTPS_PORT=4443 \
    WA_MUX_PORT=7000 \
    WA_PUBLIC_SCHEME=https \
    PW_KEYSTORE_DIR=/app/data/apk_keystore \
    WA_APK_PATCHER=/app/apk_patcher/patch_apk.py

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${WA_HTTP_PORT:-4000}/api/noise" >/dev/null || exit 1

EXPOSE 7000
ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/app/bin/privwa", "start"]
