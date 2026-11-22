import { compileClient } from "./builder";
import { getConfig } from "./config";
import { MemoryVault } from "./vault/memory";

async function bootstrap() {
  const config = getConfig();

  const vault = new MemoryVault(config);
  await vault.init();

  const tokens = new Set<string>();

  Bun.serve({
    port: config.api.port,
    routes: {
      "/build": {
        POST: async (req) => {
          const data = (await req.json()) as { name: string };
          if (!data.name) throw new Error("Missing name");

          const token = crypto.randomUUID();
          const { outputPath } = await compileClient(config, { name: data.name, token });

          tokens.add(token);
          return Response.json(outputPath);
        },
      },
      "/_temp/secret": {
        GET: async (req) => {
          const token = req.headers.get("x-token");
          if (!token || !tokens.has(token)) throw new Error("Invalid token");

          return Response.json(await vault.list());
        },
      },
      "/_temp/secret/:key": {
        GET: async (req) => {
          const token = req.headers.get("x-token");
          if (!token || !tokens.has(token)) throw new Error("Invalid token");

          return Response.json(await vault.get(req.params.key));
        },
      },
    },
  });

  console.log(`[muzzle-server] API on :${config.api.port}`);
}

if (import.meta.main) {
  await bootstrap();
}
