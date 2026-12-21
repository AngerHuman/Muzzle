# Test-only image for the browser e2e suite: runs the egress connector
# (clients/egress-connector, @muzzle/connector) and the HTTPS login target
# (e2e/browser/target) as real workspace packages.
#
# Build context is the REPO ROOT:
#   docker build -f e2e/browser/Dockerfile .
FROM oven/bun:1.4.5
WORKDIR /app

# Workspace manifests (same set as the root Dockerfile runtime stage, plus the
# connector and egress packages) so `bun install --frozen-lockfile` links the
# workspace packages exactly like a dev checkout.
COPY package.json bun.lock tsconfig.base.json ./
COPY server/package.json server/tsconfig.json ./server/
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

RUN bun install --frozen-lockfile --production

# Sources the two services import at runtime (workspace exports point at src).
COPY packages/validator/src ./packages/validator/src
COPY packages/egress/src ./packages/egress/src
COPY clients/egress-connector/src ./clients/egress-connector/src
COPY e2e/browser/target ./e2e/browser/target

# No CMD: services override the command, e.g.
#   "bun clients/egress-connector/src/main.ts"  /  "bun e2e/browser/target/main.ts"
