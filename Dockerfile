FROM oven/bun:1

WORKDIR /app

COPY package.json bun.lock tsconfig.base.json ./
COPY server/package.json server/tsconfig.json ./server/
COPY clients/basic/package.json clients/basic/tsconfig.json ./clients/basic/

RUN bun install --frozen-lockfile

COPY server/src ./server/src
COPY clients/basic ./clients/basic
RUN chmod +x ./clients/basic/build.sh

ENV API_PORT=8081
ENV MUZZLE_DB_PATH=/app/data/muzzle.db
ENV MUZZLE_ARTIFACT_DIR=/app/data/artifacts
ENV MUZZLE_STATIC_DIR=/app/web/dist

EXPOSE 8081

CMD ["bun", "server/src/index.ts"]
