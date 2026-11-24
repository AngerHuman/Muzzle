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

ENV API_PORT=8081
ENV MUZZLE_ENCLAVE_TCP_PORT=8443
ENV MUZZLE_DB_PATH=/app/data/muzzle.db
ENV MUZZLE_ARTIFACT_DIR=/app/data/artifacts
ENV MUZZLE_STATIC_DIR=/app/web/dist

# 8081 = HTTP/REST + /ws/admin; 8443 = enclave mTLS TCP channel (muzzle-tcp-v1).
# No openssl needed: self-signed Ed25519 certs are generated in-process.
EXPOSE 8081 8443

CMD ["bun", "server/src/index.ts"]
