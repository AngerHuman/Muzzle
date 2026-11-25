FROM oven/bun:1.4.5

WORKDIR /app

COPY package.json bun.lock tsconfig.base.json ./
COPY server/package.json server/tsconfig.json ./server/
COPY clients/basic/package.json clients/basic/tsconfig.json ./clients/basic/
COPY scripts/package.json ./scripts/
COPY e2e/package.json ./e2e/

RUN bun install --frozen-lockfile --production

COPY server/src ./server/src
COPY clients/basic ./clients/basic

ENV NODE_ENV=production
ENV API_PORT=8081
ENV MUZZLE_DB_PATH=/app/data/muzzle.db
ENV MUZZLE_ARTIFACT_DIR=/app/data/artifacts
ENV MUZZLE_STATIC_DIR=/app/web/dist

EXPOSE 8081

CMD ["bun", "server/src/index.ts"]
