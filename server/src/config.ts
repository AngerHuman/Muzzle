export interface Config {
  api: {
    port: number;
  };
  build: {
    script: string;
  };
  vault: {
    seedFilePath?: string;
  };
}

export function getConfig({
  apiPort = Number(process.env.API_PORT ?? 8081),
  seedFilePath = process.env.VAULT_SEED_FILE_PATH ?? process.env.INITIAL_CONFIG_PATH,
  script = process.env.CLIENT_BUILD_SCRIPT ??
    new URL("../../clients/basic/build.sh", import.meta.url).pathname,
} = {}): Config {
  return {
    api: {
      port: apiPort,
    },
    build: {
      script,
    },
    vault: {
      seedFilePath,
    },
  };
}
