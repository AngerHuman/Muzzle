# Hub image: multi-stage build (web console + runtime). Build context is the
# REPO ROOT (the build needs web/, packages/, clients/ and version.txt):
#   docker build -f server/Dockerfile .
#
# Every stage copies ALL workspace package.json manifests so Bun can resolve
# the workspace graph, then installs with --filter so the image links only the
# workspaces it actually needs. Camoucat/Playwright (@muzzle/browser-worker),
# the egress connector, e2e and scripts never enter this image.

# ---- web console build ----------------------------------------------------
# Bundle the SPA with `bun build`: the dev server (Vite) is a devDependency
# and never enters the image; only its compiled output does.
FROM oven/bun:1.4.5 AS web

WORKDIR /app

COPY package.json bun.lock tsconfig.base.json ./
COPY server/package.json server/tsconfig.json ./server/
COPY server/browser-worker/package.json ./server/browser-worker/
COPY clients/basic/package.json clients/basic/tsconfig.json ./clients/basic/
COPY clients/execd/package.json ./clients/execd/
COPY clients/egress-connector/package.json clients/egress-connector/tsconfig.json ./clients/egress-connector/
COPY scripts/package.json ./scripts/
COPY packages/protocol/package.json packages/protocol/tsconfig.json ./packages/protocol/
COPY packages/validator/package.json packages/validator/tsconfig.json ./packages/validator/
COPY packages/wire/package.json packages/wire/tsconfig.json ./packages/wire/
COPY packages/tunnel/package.json packages/tunnel/tsconfig.json ./packages/tunnel/
COPY packages/egress/package.json packages/egress/tsconfig.json ./packages/egress/
COPY e2e/package.json ./e2e/
COPY web/package.json web/tsconfig.json ./web/

# Filtered install: only @muzzle/web (+ its workspace deps). Production deps
# suffice: react/react-dom are runtime deps of the workspace.
RUN bun install --frozen-lockfile --production --filter @muzzle/web

# web/src imports @muzzle/protocol (workspace, exports ./src/index.ts).
COPY packages/protocol ./packages/protocol
COPY web/src ./web/src
RUN bun --cwd web build

# ---- runtime ----------------------------------------------------------------
FROM oven/bun:1.4.5

# Product version and commit, injected by the release workflow
# (`.github/workflows/docker.yml`). The version the server *reports* comes from
# `version.txt` below — the single source of truth — while these two label the
# image itself (`org.opencontainers.image.*`) and are the fallback an exclave
# build inside this container embeds (`MUZZLE_VERSION`, see
# clients/basic/src/version.ts).
ARG MUZZLE_VERSION=unknown
ARG MUZZLE_COMMIT=unknown
ENV MUZZLE_VERSION=${MUZZLE_VERSION}
ENV MUZZLE_COMMIT=${MUZZLE_COMMIT}

# OCI provenance, so a plain local `docker build` is labelled too. The release
# workflow passes the same keys as build labels (with the authoritative
# version/commit from `version.txt` and the release SHA), which override these
# defaults.
LABEL org.opencontainers.image.title="Muzzle"
LABEL org.opencontainers.image.description="Self-hosted secrets gateway for AI agents"
LABEL org.opencontainers.image.version="${MUZZLE_VERSION}"
LABEL org.opencontainers.image.revision="${MUZZLE_COMMIT}"

WORKDIR /app

COPY package.json bun.lock tsconfig.base.json ./
# The product version the server reads at startup (SSOT: the repo-root file).
COPY version.txt ./version.txt
# All workspace manifests (same set as the web stage) so Bun resolves the
# workspace graph; the filtered install below links only the Hub runtime.
COPY server/package.json server/tsconfig.json ./server/
COPY server/browser-worker/package.json ./server/browser-worker/
COPY clients/basic/package.json clients/basic/tsconfig.json ./clients/basic/
COPY clients/execd/package.json ./clients/execd/
COPY clients/egress-connector/package.json clients/egress-connector/tsconfig.json ./clients/egress-connector/
COPY scripts/package.json ./scripts/
COPY packages/protocol/package.json packages/protocol/tsconfig.json ./packages/protocol/
COPY packages/validator/package.json packages/validator/tsconfig.json ./packages/validator/
COPY packages/wire/package.json packages/wire/tsconfig.json ./packages/wire/
COPY packages/tunnel/package.json packages/tunnel/tsconfig.json ./packages/tunnel/
COPY packages/egress/package.json packages/egress/tsconfig.json ./packages/egress/
COPY e2e/package.json ./e2e/
COPY web/package.json ./web/

# Filtered install: only what the Hub runtime needs — the server, the exclave
# client tree (clients/basic, which the console compiles into artifacts at
# runtime) and execd (whose tree the console builds for download tokens).
# @muzzle/browser-worker (camoucat/playwright), the connector, e2e, scripts
# and web are NOT installed.
RUN bun install --frozen-lockfile --production \
    --filter @muzzle/server --filter @muzzle/exclave --filter @muzzle/execd

COPY server/src ./server/src
COPY server/fixtures ./server/fixtures
COPY clients/basic ./clients/basic
# The console mints execd download tokens by building this tree at runtime.
COPY clients/execd ./clients/execd
# The server and the exclave build both import @muzzle/protocol at runtime.
COPY packages/protocol ./packages/protocol
# The server imports @muzzle/validator at runtime.
COPY packages/validator ./packages/validator
# The v2 codec and host layer are imported at runtime by the server and the
# exclave build.
COPY packages/wire ./packages/wire
COPY packages/tunnel ./packages/tunnel
# The browser egress gateway (server/src/features/browser) imports the shared
# gateway<->connector mux wire at runtime.
COPY packages/egress ./packages/egress
COPY --from=web /app/web/dist ./web/dist

ENV NODE_ENV=production
ENV API_PORT=8081
ENV MUZZLE_EXCLAVE_TCP_PORT=8443
ENV MUZZLE_DB_PATH=/app/data/muzzle.db
ENV MUZZLE_ARTIFACT_DIR=/app/data/artifacts
ENV MUZZLE_STATIC_DIR=/app/web/dist

# 8081 = HTTP/REST + /ws/admin; 8443 = exclave mTLS TCP channel (muzzle-tcp-v2).
# No openssl needed: self-signed ML-DSA-65 certs are generated in-process
# (MUZZLE_TLS_CERT_ALG can override; see server/src/core/config.ts).
EXPOSE 8081 8443

CMD ["bun", "server/src/index.ts"]
