# Hub image: multi-stage build (web console + runtime). Build context is the
# REPO ROOT (the build needs web/, packages/, clients/ and version.txt):
#   docker build -f server/Dockerfile .
#
# Every stage copies ALL workspace package.json manifests so Bun can resolve
# the workspace graph, then installs with --filter so the image links only the
# workspaces it actually needs. Camoucat/Playwright (@muzzle/navigator) and
# e2e never enter this image; the scripts workspace enters the RUNTIME stage
# only, for the `bun run pair` operator entrypoint (0.10.13 T45) — its
# dependencies are workspace-only, so no external package comes with it.

# ---- web console build ----------------------------------------------------
# Bundle the SPA with `bun build`: the dev server (Vite) is a devDependency
# and never enters the image; only its compiled output does.
FROM oven/bun:1.5.0 AS web

WORKDIR /app

COPY package.json bun.lock tsconfig.base.json ./
COPY server/package.json server/tsconfig.json ./server/
COPY navigator/package.json ./navigator/
COPY clients/basic/package.json clients/basic/tsconfig.json ./clients/basic/
COPY clients/execd/package.json ./clients/execd/
COPY scripts/package.json ./scripts/
COPY packages/node-kit/package.json packages/node-kit/tsconfig.json ./packages/node-kit/
COPY packages/protocol/package.json packages/protocol/tsconfig.json ./packages/protocol/
COPY packages/validator/package.json packages/validator/tsconfig.json ./packages/validator/
COPY packages/wire/package.json packages/wire/tsconfig.json ./packages/wire/
COPY packages/tunnel/package.json packages/tunnel/tsconfig.json ./packages/tunnel/
COPY e2e/package.json ./e2e/
COPY web/package.json web/tsconfig.json ./web/

# Filtered install: only @muzzle/web (+ its workspace deps). Production deps
# suffice: react/react-dom are runtime deps of the workspace.
RUN bun install --frozen-lockfile --production --filter @muzzle/web

# web/src imports @muzzle/protocol (workspace, exports ./src/index.ts).
# Protocol's runtime guards import @muzzle/validator, so its source tree must
# be present in the web build stage too.
COPY packages/protocol ./packages/protocol
COPY packages/validator/src ./packages/validator/src
COPY web/src ./web/src
RUN bun --cwd web build

# ---- runtime ----------------------------------------------------------------
FROM oven/bun:1.5.0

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
COPY navigator/package.json ./navigator/
COPY clients/basic/package.json clients/basic/tsconfig.json ./clients/basic/
COPY clients/execd/package.json ./clients/execd/
COPY scripts/package.json ./scripts/
COPY packages/node-kit/package.json packages/node-kit/tsconfig.json ./packages/node-kit/
COPY packages/protocol/package.json packages/protocol/tsconfig.json ./packages/protocol/
COPY packages/validator/package.json packages/validator/tsconfig.json ./packages/validator/
COPY packages/wire/package.json packages/wire/tsconfig.json ./packages/wire/
COPY packages/tunnel/package.json packages/tunnel/tsconfig.json ./packages/tunnel/
COPY e2e/package.json ./e2e/
COPY web/package.json ./web/

# Filtered install: only what the Hub runtime needs — the server, the exclave
# client tree (clients/basic, which the console compiles into artifacts at
# runtime), execd (whose tree the console builds for download tokens) and the
# scripts workspace (0.10.13 T45: `docker exec -it muzzle bun run pair` runs
# scripts/pair.ts from /app, which resolves @muzzle/protocol through the
# scripts workspace's own node_modules links; those deps are workspace-only,
# so no external package enters the image).
# @muzzle/navigator (camoucat/playwright), e2e and web are NOT installed.
RUN bun install --frozen-lockfile --production \
    --filter @muzzle/server --filter @muzzle/exclave --filter @muzzle/execd \
    --filter @muzzle/scripts

COPY server/src ./server/src
COPY server/fixtures ./server/fixtures
# Operator entrypoint exec'd into the running container (0.10.13 T45):
# `docker exec -it muzzle bun run pair` mints a web console pairing code
# against the API_PORT the Hub binds (MUZZLE_URL still wins when set).
# pair.ts reaches ../server/src/features/auth/pairing, copied above.
COPY scripts/pair.ts ./scripts/pair.ts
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
# The shared node fs/crypto primitives: imported at runtime by the server and
# by the exclave/execd trees the console compiles into artifacts in this image.
COPY packages/node-kit ./packages/node-kit
COPY --from=web /app/web/dist ./web/dist

# 0.10.9 T25: the server now runs as the non-root `bun` user (the entrypoint
# below drops to it), so it must be able to READ the whole tree. BuildKit
# COPY preserves host file permissions — normalize the read bits so a
# restrictive host umask (e.g. 0600 files) cannot lock the bun user out of
# the code it runs. /app stays ROOT-owned (read-only for everyone at
# runtime; compose mounts a read-only rootfs) so the server can never modify
# its own code.
COPY server/docker-entrypoint.sh ./server/
RUN chmod -R a+rX /app \
    && chmod +x ./server/docker-entrypoint.sh

# Pre-create the data mountpoint owned by the runtime user (0700, like every
# directory the Hub creates for its own data). A plain `docker run` without a
# mount then works out of the box, and a fresh NAMED volume mounted over
# /app/data inherits this ownership/mode (Docker copies an image directory's
# ownership into a new volume). Bind mounts (compose ./data) shadow it — the
# entrypoint fixes those up at start.
RUN mkdir -p /app/data \
    && chown bun:bun /app/data \
    && chmod 0700 /app/data

ENV NODE_ENV=production
ENV API_PORT=8081
ENV MUZZLE_EXCLAVE_TCP_PORT=8443
ENV MUZZLE_DB_PATH=/app/data/muzzle.db
ENV MUZZLE_ARTIFACT_DIR=/app/data/artifacts
ENV MUZZLE_STATIC_DIR=/app/web/dist
# The runtime user's home: the base image defaults HOME to /root, which the
# dropped bun user can neither read nor write. compose mounts a tmpfs over
# /home/bun so provider CLIs and tools that write to $HOME keep working on
# the read-only rootfs.
ENV HOME=/home/bun
# Cross-target exclave builds (`bun build --compile --target=bun-darwin-arm64`
# and friends) download the target bun runtime (~140 MB per target) into the
# bun install cache. Point the cache at the persistent data volume so it
# survives restarts on the read-only rootfs instead of failing with EROFS.
# Regenerable cache — exclude it from backups. Forwarded to the build
# subprocess via the allowlist in server/src/features/exclaves/build.ts.
ENV BUN_INSTALL_CACHE_DIR=/app/data/.bun-cache

# 8081 = HTTP/REST + /ws/admin; 8443 = exclave mTLS TCP channel (muzzle-tcp-v2).
# No openssl needed: self-signed ML-DSA-65 certs are generated in-process
# (MUZZLE_TLS_CERT_ALG can override; see server/src/core/config.ts).
EXPOSE 8081 8443

# 0.10.9 T25: the entrypoint starts as root ONLY to migrate /app/data
# ownership (existing root-owned bind mounts keep working — see the script
# header and docs/ops/docker-deployment.md), then setpriv drops to the `bun`
# user (uid 1000) with --clear-groups --no-new-privs and execs the CMD, so
# the server runs with an empty capability set. The compose service grants
# the root phase exactly CHOWN/SETUID/SETGID on top of cap_drop: ALL.
# Defense in depth: the server itself refuses to start as uid 0 under
# NODE_ENV=production (MUZZLE_ALLOW_ROOT opt-out for disposable dev
# containers only) — see rootRuntimeRefusal in server/src/core/config.ts.
ENTRYPOINT ["/app/server/docker-entrypoint.sh"]
CMD ["bun", "server/src/index.ts"]
