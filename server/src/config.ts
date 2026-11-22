export interface Config {
  api: {
    baseUrl: string;
    port: number;
  };
  build: {
    dist: string;
    script: string;
  };
  vault: {
    seedFilePath?: string;
  };
}

export function getConfig({
  apiPort = Number(process.env.API_PORT ?? 8081),
  apiBaseUrl = process.env.API_BASE_URL,
  seedFilePath = process.env.VAULT_SEED_FILE_PATH ?? process.env.INITIAL_CONFIG_PATH,
  dist = process.env.DIST_DIR ?? new URL("../../dist", import.meta.url).pathname,
  script = process.env.CLIENT_BUILD_SCRIPT ??
    new URL("../../clients/basic/build.sh", import.meta.url).pathname,
} = {}): Config {
  return {
    api: {
      port: apiPort,
      baseUrl: apiBaseUrl ?? `http://127.0.0.1:${apiPort}`,
    },
    build: {
      dist,
      script,
    },
    vault: {
      seedFilePath,
    },
  };
}
