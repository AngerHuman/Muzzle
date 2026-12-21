# syntax=docker/dockerfile:1
FROM oven/bun:1.4.5

# iptables/ip6tables for the entrypoint's UDP egress block, plus the Firefox
# runtime libraries the pinned Camoucat browser needs (the base image is a
# bare Debian without them; without these the browser cannot launch). Package
# set proven in the browser-egress spike (bookworm); the names resolve on
# trixie as well.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       iptables ca-certificates \
       libgtk-3-0 libdbus-glib-1-2 libxt6 libx11-xcb1 libasound2 \
       libxcomposite1 libxdamage1 libxrandr2 libgbm1 libxkbcommon0 \
       libpango-1.0-0 libcairo2 libatspi2.0-0 libcups2 libdrm2 libnss3 libnspr4 \
       libxfixes3 libxrender1 libxi6 libxext6 \
    && rm -rf /var/lib/apt/lists/*

# POC browser worker: Camoucat (anti-detect Firefox) behind a per-session HTTP
# CONNECT proxy, controlled by the Hub over a narrow authenticated HTTP API.
#
# Build context is the REPO ROOT, so from the repo root:
#   docker build -f server/browser-worker/Dockerfile .
# The worker is a root workspace (@muzzle/browser-worker); this image installs
# ONLY that workspace (plus its @muzzle/validator dependency) via a filtered
# root install, so the Hub, web, connector and e2e trees stay out of it.

WORKDIR /app

# All workspace manifests so Bun resolves the workspace graph; the filtered
# install below links only @muzzle/browser-worker into the image.
COPY package.json bun.lock ./
COPY server/package.json ./server/
COPY server/browser-worker/package.json ./server/browser-worker/
COPY clients/basic/package.json ./clients/basic/
COPY clients/execd/package.json ./clients/execd/
COPY clients/egress-connector/package.json ./clients/egress-connector/
COPY scripts/package.json ./scripts/
COPY packages/protocol/package.json ./packages/protocol/
COPY packages/validator/package.json ./packages/validator/
COPY packages/wire/package.json ./packages/wire/
COPY packages/tunnel/package.json ./packages/tunnel/
COPY packages/egress/package.json ./packages/egress/
COPY e2e/package.json ./e2e/
COPY web/package.json ./web/

# Filtered install: camoucat + playwright-core land ONLY in this image.
RUN bun install --frozen-lockfile --production --filter @muzzle/browser-worker

# Runtime sources: the worker and its one workspace dependency
# (@muzzle/validator, exports ./src/index.ts).
COPY packages/validator/src ./packages/validator/src
COPY server/browser-worker/src ./server/browser-worker/src
COPY server/browser-worker/docker-entrypoint.sh ./server/browser-worker/
RUN chmod +x ./server/browser-worker/docker-entrypoint.sh

# NOTE on pre-provisioning (this worker has no internet route at runtime):
# the Camoucat browser cache (~/.cache/camoucat, ~2.5 GB, pinned build
# v159.0-beta.48) and the fpgen model (~1.5 MB, CAMOUCAT_FPGEN_DATA or
# ~/.cache/camoucat/fpgen) are NOT downloaded here. Both must be pre-provisioned
# via volume mounts, e.g.:
#   -v ~/.cache/camoucat:/root/.cache/camoucat:ro
#   -e CAMOUCAT_FPGEN_DATA=/models/fpgen -v /path/to/fpgen-model:/models/fpgen:ro
# See server/browser-worker/README.md for the exact staging.

ENV NODE_ENV=production
WORKDIR /app/server/browser-worker
EXPOSE 9300

# The compose service must grant cap_add: NET_ADMIN so the entrypoint can block
# all UDP egress (defense-in-depth against WebRTC/QUIC bypassing the proxy).
ENTRYPOINT ["/app/server/browser-worker/docker-entrypoint.sh"]
CMD ["bun", "src/main.ts"]
