# syntax=docker/dockerfile:1
FROM oven/bun:1.5.0

# iptables/ip6tables for the entrypoint's egress lockdown (OUTPUT
# default-drop + UDP reject), plus the Firefox runtime libraries the pinned
# Camoucat browser needs (the base image is a bare Debian without them;
# without these the browser cannot launch). Package set proven in the
# browser-egress spike (bookworm); the names resolve on trixie as well. The
# entrypoint drops root via setpriv (util-linux, part of the base image)
# with all capabilities removed after applying the lockdown.
#
# tini: minimal init wrapped around the supervisor by the entrypoint (and
# compose's init: true adds docker-init as PID 1 on top). Round-2 finding:
# bun as PID 1 does not reap orphaned Firefox grandchildren reparented to
# it — defunct processes accumulated until the cgroup pids_limit was
# exhausted and session opens failed with 500. tini reaps adopted orphans
# and forwards signals; it needs no privileges.
#
# xvfb: the navigator launches Camoucat with headless: "virtual" — the
# launcher (camoucore virtdisplay.js) starts a per-session Xvfb IN the
# supervisor process (found via `which Xvfb` on the supervisor's PATH,
# spawned under `setpriv --pdeathsig TERM`) and runs the browser headed on
# it. Xvfb needs no fonts (-fp built-ins) and no xauth (-ac); apt pulls the
# rest (xserver-common, xkbcomp via x11-xkb-utils) as hard Depends. Xvfb
# writes only to /tmp (.X<N>-lock, .X11-unix/X<N>), which compose mounts as
# a 1777 tmpfs; the entrypoint pre-creates /tmp/.X11-unix (1777).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       iptables ca-certificates xvfb tini \
       libgtk-3-0 libdbus-glib-1-2 libxt6 libx11-xcb1 libasound2 \
       libxcomposite1 libxdamage1 libxrandr2 libgbm1 libxkbcommon0 \
       libpango-1.0-0 libcairo2 libatspi2.0-0 libcups2 libdrm2 libnss3 libnspr4 \
       libxfixes3 libxrender1 libxi6 libxext6 \
    && rm -rf /var/lib/apt/lists/*

# The base image ships a `bun` user (UID/GID 1000) — the typical host user ID.
# The entrypoint applies the egress lockdown as root (NET_ADMIN), then drops
# to the `bun` user via setpriv. R4: the supervisor keeps ONLY ambient
# CAP_SETUID/CAP_SETGID (everything else dropped, NoNewPrivs set) so the
# browser wrapper can setpriv-drop the browser child to the dedicated
# `browser` user (UID 1001) created here. The browser therefore runs as a
# different uid than the supervisor/control API/ingress: it cannot read the
# supervisor's environment or the TLS key material (root:bun 0640 copies),
# and /app stays root-owned (read-only rootfs in compose) so neither
# process can modify the code.
# Using the existing `bun` user for the supervisor means bind-mounted host
# directories (Camoucat cache, fpgen model) stay readable after the drop,
# since the host user is also typically UID 1000.
RUN useradd --system --uid 1001 --home-dir /home/browser --shell /usr/sbin/nologin browser \
    && mkdir -p /home/browser \
    && chown -R bun:bun /home/bun 2>/dev/null || true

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
COPY packages/node-kit/package.json ./packages/node-kit/
COPY packages/protocol/package.json ./packages/protocol/
COPY packages/validator/package.json ./packages/validator/
COPY packages/wire/package.json ./packages/wire/
COPY packages/tunnel/package.json ./packages/tunnel/
COPY e2e/package.json ./e2e/
COPY web/package.json ./web/

# Filtered install: camoucat + playwright-core land ONLY in this image.
RUN bun install --frozen-lockfile --production --filter @muzzle/navigator

# Phase 1 (binary streaming) recordVideo: Playwright renders the .webm through
# its pinned ffmpeg build, resolved at RUNTIME from the browser registry dir
# ($HOME/.cache/ms-playwright/ffmpeg-1011/ffmpeg-linux for playwright-core
# 1.62.0). The navigator has no internet route at runtime, so the ~5 MB
# binary is baked into the image at build time. sessions.ts pre-checks its
# presence before opening a recording context, so a missing binary fails
# that open with a coded error instead of crashing the supervisor.
RUN HOME=/home/bun bun navigator/node_modules/playwright-core/cli.js install ffmpeg \
    && chmod -R a+rX /home/bun/.cache/ms-playwright

# Runtime sources: the navigator and its workspace dependencies
# (@muzzle/validator and @muzzle/protocol, exports point at ./src).
# /app stays ROOT-owned: with the compose read_only rootfs neither the
# supervisor nor the browser can modify the code at runtime.
# The root version.txt is the product-version owner the navigator's /health
# answers from (navigator/src/version.ts resolves ../../version.txt).
COPY version.txt ./version.txt
COPY packages/validator/src ./packages/validator/src
COPY packages/protocol/src ./packages/protocol/src
COPY navigator/src ./navigator/src
COPY navigator/docker-entrypoint.sh ./navigator/
COPY navigator/browser-launcher.sh ./navigator/
# BuildKit COPY preserves host file permissions — normalize so a restrictive
# host umask (e.g. 0600 files) cannot lock the non-root supervisor out of the
# code it must read. /app stays root-owned (read-only for everyone at runtime).
RUN chmod -R a+rX /app \
    && chmod +x ./navigator/docker-entrypoint.sh ./navigator/browser-launcher.sh

# R4: the base image ships /home/bun as 0700. The uid-split wrapper
# setpriv-drops the browser child to uid 1001, which must then exec the real
# browser binary and read its sibling files (addons/, libs/) via the REAL
# path under /home/bun/.cache/camoucat (the read-only cache bind mount).
# Open the home dir to traverse-only (0711: no listing for group/other) at
# build time — the compose rootfs is read-only, so this cannot be done at
# container start. (Kept in a late layer so source changes do not invalidate
# the install cache.) Nothing secret lives under /home/bun: TLS material is
# in /run/navigator-tls(-secure) (root:bun 0640) and the control token is
# env-only. Operators bind-mounting a cache with restrictive perms must keep
# it world-traversable (o+x) for the browser uid.
RUN chmod 0711 /home/bun

# Phase 1 persistent profiles: pre-create the profile volume mountpoint in
# the image. Docker copies an image directory's ownership/mode into a fresh
# named volume mounted over it, so a new `navigator-profiles` volume starts
# bun-owned 0711 instead of root-owned 0755. The entrypoint chowns the volume
# to bun at every start and the supervisor's ProfileStore enforces the 0711
# mode itself as the owner (self-healing); this layer also covers runtimes
# that skip the entrypoint prep. 0711 = traverse-only for group/other: the
# browser uid (1001) can reach its own staging dir by exact path but can
# neither list saved profiles nor sibling staging dirs. Profile dirs
# themselves are created 0700 by the supervisor at runtime. The compose
# rootfs is read-only, so this cannot be fixed up at container start.
RUN mkdir -p /var/lib/navigator/profiles/.staging \
    && chmod 0711 /var/lib/navigator /var/lib/navigator/profiles /var/lib/navigator/profiles/.staging \
    && chown -R bun:bun /var/lib/navigator

# NOTE on pre-provisioning (this navigator has no internet route at runtime):
# the Camoucat browser cache (~2.5 GB, pinned build v159.0-beta.48) and the
# fpgen model (~1.5 MB) are NOT downloaded here. Both must be pre-provisioned
# via volume mounts at the paths below. Both mounts are READ-ONLY (:ro) — the
# kernel enforces EROFS on writes. Writable runtime paths (fontconfig cache,
# temp profiles, crash dumps, the per-session Xvfb display socket/lock under
# /tmp) are provided via tmpfs overlays in the compose file, owned by the
# bun user (uid 1000):
#   -v ~/.cache/camoucat:/home/bun/.cache/camoucat:ro
#   -e CAMOUCAT_FPGEN_DATA=/models/fpgen -v /path/to/fpgen-model:/models/fpgen:ro
# See navigator/README.md for the exact staging.

ENV NODE_ENV=production
ENV HOME=/home/bun
WORKDIR /app/navigator
EXPOSE 9300 9444

# The compose service grants the entrypoint root phase a minimal cap set on
# top of cap_drop: ALL (NET_ADMIN for the lockdown, DAC_OVERRIDE to read
# operator-mounted 0600 TLS keys, CHOWN for tmpfs ownership, SETUID/SETGID for
# the drop). The entrypoint then drops to the bun supervisor via setpriv,
# keeping only ambient CAP_SETUID/CAP_SETGID (for the browser uid-split
# wrapper) + CAP_DAC_OVERRIDE (so the supervisor's Playwright driver can
# delete the browser-uid-owned profile tree at close — Firefox umask 077);
# the wrapper clears all caps before the browser exec, so the browser child
# itself runs as uid 1001 with zero capabilities and NoNewPrivs.
ENTRYPOINT ["/app/navigator/docker-entrypoint.sh"]
CMD ["bun", "src/main.ts"]
