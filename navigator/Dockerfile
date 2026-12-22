# syntax=docker/dockerfile:1
FROM oven/bun:1.4.5

# iptables/ip6tables for the entrypoint's egress lockdown (OUTPUT
# default-drop + UDP reject), plus the Firefox runtime libraries the pinned
# Camoucat browser needs (the base image is a bare Debian without them;
# without these the browser cannot launch). Package set proven in the
# browser-egress spike (bookworm); the names resolve on trixie as well. The
# entrypoint drops root via setpriv (util-linux, part of the base image)
# with all capabilities removed after applying the lockdown.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       iptables ca-certificates \
       libgtk-3-0 libdbus-glib-1-2 libxt6 libx11-xcb1 libasound2 \
       libxcomposite1 libxdamage1 libxrandr2 libgbm1 libxkbcommon0 \
       libpango-1.0-0 libcairo2 libatspi2.0-0 libcups2 libdrm2 libnss3 libnspr4 \
       libxfixes3 libxrender1 libxi6 libxext6 \
    && rm -rf /var/lib/apt/lists/*

# The base image ships a `bun` user (UID/GID 1000) — the typical host user ID.
# The entrypoint applies the egress lockdown as root (NET_ADMIN), then drops
# to the `bun` user via setpriv with all capabilities removed and
# no_new_privs set.
# Using the existing user means bind-mounted host directories (Camoucat cache,
# fpgen model) stay readable after the drop, since the host user is also
# typically UID 1000.
# The browser, control API and temp profiles all run unprivileged as `bun`
# with zero capabilities (CapEff/CapPrm/CapInh/CapAmb = 0, NoNewPrivs = 1).
RUN chown -R bun:bun /home/bun 2>/dev/null || true

# POC navigator: Camoucat (anti-detect Firefox) behind a per-session loopback
# HTTP CONNECT proxy whose upstream is the egress ingress (:9444) the exclave
# host dials out to, controlled by the Hub over a narrow authenticated API.
#
# Build context is the REPO ROOT, so from the repo root:
#   docker build -f navigator/Dockerfile .
# The navigator is a root workspace (@muzzle/navigator); this image installs
# ONLY that workspace (plus its @muzzle/validator and @muzzle/protocol
# dependencies) via a filtered root install, so the Hub, web and e2e trees
# stay out of it.

WORKDIR /app

# All workspace manifests so Bun resolves the workspace graph; the filtered
# install below links only @muzzle/navigator into the image.
COPY package.json bun.lock ./
COPY server/package.json ./server/
COPY navigator/package.json ./navigator/
COPY clients/basic/package.json ./clients/basic/
COPY clients/execd/package.json ./clients/execd/
COPY scripts/package.json ./scripts/
COPY packages/protocol/package.json ./packages/protocol/
COPY packages/validator/package.json ./packages/validator/
COPY packages/wire/package.json ./packages/wire/
COPY packages/tunnel/package.json ./packages/tunnel/
COPY e2e/package.json ./e2e/
COPY web/package.json ./web/

# Filtered install: camoucat + playwright-core land ONLY in this image.
RUN bun install --frozen-lockfile --production --filter @muzzle/navigator

# Runtime sources: the navigator and its workspace dependencies
# (@muzzle/validator and @muzzle/protocol, exports point at ./src).
COPY packages/validator/src ./packages/validator/src
COPY packages/protocol/src ./packages/protocol/src
COPY navigator/src ./navigator/src
COPY navigator/docker-entrypoint.sh ./navigator/
RUN chmod +x ./navigator/docker-entrypoint.sh \
    && chown -R bun:bun /app/navigator /app/packages

# NOTE on pre-provisioning (this navigator has no internet route at runtime):
# the Camoucat browser cache (~2.5 GB, pinned build v159.0-beta.48) and the
# fpgen model (~1.5 MB) are NOT downloaded here. Both must be pre-provisioned
# via volume mounts at the paths below. Both mounts are READ-ONLY (:ro) — the
# kernel enforces EROFS on writes. Writable runtime paths (fontconfig cache,
# temp profiles, crash dumps) are provided via tmpfs overlays in the compose
# file, owned by the bun user (uid 1000):
#   -v ~/.cache/camoucat:/home/bun/.cache/camoucat:ro
#   -e CAMOUCAT_FPGEN_DATA=/models/fpgen -v /path/to/fpgen-model:/models/fpgen:ro
# See navigator/README.md for the exact staging.

ENV NODE_ENV=production
ENV HOME=/home/bun
WORKDIR /app/navigator
EXPOSE 9300 9444

# The compose service must grant cap_add: NET_ADMIN so the entrypoint can
# apply the egress lockdown (OUTPUT default-drop + UDP reject).
# The entrypoint then drops to the bun user via setpriv with all capabilities
# removed (--inh-caps=-all --bounding-set=-all --no-new-privs), so the browser
# and control API run with zero capabilities and no_new_privs set.
ENTRYPOINT ["/app/navigator/docker-entrypoint.sh"]
CMD ["bun", "src/main.ts"]
