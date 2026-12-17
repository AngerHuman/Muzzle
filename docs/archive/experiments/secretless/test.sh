#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")"

mkdir -p dist

# Same packaging model as clients/basic: one self-contained executable.
bun build --compile client.ts --outfile dist/secretless-client

exec bun run test.ts
