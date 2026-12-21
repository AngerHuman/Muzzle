# Test-only image for the browser e2e suite: runs the egress connector
# (clients/egress-connector, @muzzle/connector) and the HTTPS login target
# (e2e/browser/target, part of @muzzle/e2e) as real workspace packages.
#
# Build context is the REPO ROOT:
#   docker build -f e2e/browser/Dockerfile .
FROM oven/bun:1.4.5
WORKDIR /app

# All workspace manifests (same set as server/Dockerfile) so Bun resolves the
# workspace graph; the filtered install below links only the two workspaces
# these services need.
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

# Filtered install: only the connector and the e2e workspace (the login target
# runs from e2e/browser/target and resolves @muzzle/validator through the e2e
# workspace). Camoucat/Playwright (@muzzle/browser-worker), the Hub and web
# stay out of this test image.
RUN bun install --frozen-lockfile --production \
    --filter @muzzle/connector --filter @muzzle/e2e

# Sources the two services import at runtime (workspace exports point at src).
COPY packages/validator/src ./packages/validator/src
COPY packages/egress/src ./packages/egress/src
COPY clients/egress-connector/src ./clients/egress-connector/src
COPY e2e/browser/target ./e2e/browser/target

# No CMD: services override the command, e.g.
#   "bun clients/egress-connector/src/main.ts"  /  "bun e2e/browser/target/main.ts"
