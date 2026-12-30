# Test-only image for the browser e2e suite: runs the exclave egress agent
# (e2e/browser/exclave-agent.ts, driving the real clients/basic EgressManager)
# and the HTTPS login target (e2e/browser/target) as real workspace code.
#
# Build context is the REPO ROOT:
#   docker build -f e2e/browser/Dockerfile .
FROM oven/bun:1.5.0
WORKDIR /app

# All workspace manifests (same set as server/Dockerfile) so Bun resolves the
# workspace graph; the filtered install below links only the workspaces these
# services need.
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

# Filtered install: the exclave client workspace (its egress manager imports
# @muzzle/protocol + @muzzle/validator) and the e2e workspace (the login
# target). Camoucat/Playwright (@muzzle/navigator), the Hub and web stay out
# of this test image.
RUN bun install --frozen-lockfile --production \
    --filter @muzzle/exclave --filter @muzzle/e2e

# Sources the services import at runtime (workspace exports point at src).
COPY packages/validator/src ./packages/validator/src
COPY packages/protocol/src ./packages/protocol/src
COPY clients/basic/src/egress ./clients/basic/src/egress
COPY e2e/browser/exclave-agent.ts ./e2e/browser/exclave-agent.ts
COPY e2e/browser/grant-file.ts ./e2e/browser/grant-file.ts
COPY e2e/browser/target ./e2e/browser/target

# No CMD: services override the command, e.g.
#   "bun e2e/browser/exclave-agent.ts"  /  "bun e2e/browser/target/main.ts"
