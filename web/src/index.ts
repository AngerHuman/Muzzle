import { serve } from "bun";
import index from "./index.html";
import {
  authStartupLines,
  handleLogin,
  handleLogout,
  handlePair,
  handlePairConnect,
  handleSession,
  rejectCrossSite,
  requireSession,
} from "./server/auth";
import {
  artifactFileName,
  createClient,
  getClientArtifact,
  HttpError,
  listClients,
  listSecrets,
} from "./server/mock";
import type { BuildClientInput } from "./shared/types";

function apiJson(data: unknown, status = 200): Response {
  return Response.json(data, {
    status,
    headers: { "cache-control": "no-store" },
  });
}

function apiError(error: unknown): Response {
  if (error instanceof HttpError) {
    return apiJson({ error: error.message }, error.status);
  }

  console.error("[muzzle-web] Unhandled API error", error);
  return apiJson({ error: "Internal server error." }, 500);
}

async function readJson(req: Request): Promise<unknown> {
  try {
    return await req.json();
  } catch {
    throw new HttpError(400, "Expected a JSON request body.");
  }
}

const server = serve({
  port: Number(process.env.PORT ?? 3000),

  routes: {
    "/api/health": {
      GET() {
        return apiJson({ ok: true, mock: true });
      },
    },

    "/api/auth/session": {
      GET(req) {
        return handleSession(req);
      },
    },

    "/api/auth/login": {
      POST(req, server) {
        const ip = server.requestIP(req)?.address ?? "local";
        return handleLogin(req, ip);
      },
    },

    "/api/auth/logout": {
      POST(req) {
        return handleLogout(req);
      },
    },

    "/api/auth/pair": {
      POST(req, server) {
        const ip = server.requestIP(req)?.address ?? "local";
        return handlePair(req, ip);
      },
    },

    "/auth/connect/:code": {
      GET(req) {
        return handlePairConnect(req, req.params.code);
      },
    },

    "/api/clients": {
      async GET(req) {
        return requireSession(req) ?? apiJson(await listClients());
      },
    },

    "/api/clients/build": {
      async POST(req) {
        const crossSite = rejectCrossSite(req);
        if (crossSite) return crossSite;

        const unauthorized = requireSession(req);
        if (unauthorized) return unauthorized;

        try {
          const input = (await readJson(req)) as BuildClientInput;
          const client = await createClient(input);
          return apiJson({ client, fileName: artifactFileName(client) }, 201);
        } catch (error) {
          return apiError(error);
        }
      },
    },

    "/api/clients/:id/download": {
      async GET(req) {
        const unauthorized = requireSession(req);
        if (unauthorized) return unauthorized;

        try {
          const { fileName, body } = await getClientArtifact(req.params.id);
          return new Response(body, {
            headers: {
              "cache-control": "no-store",
              "content-disposition": `attachment; filename="${fileName}"`,
              "content-type": "application/json; charset=utf-8",
            },
          });
        } catch (error) {
          return apiError(error);
        }
      },
    },

    "/api/secrets": {
      async GET(req) {
        return requireSession(req) ?? apiJson(await listSecrets());
      },
    },

    "/api/*": () => apiJson({ error: "Not found." }, 404),

    // Client-side routes (/login, /clients, /secrets) all render the same SPA.
    "/*": index,
  },

  development: process.env.NODE_ENV !== "production" && {
    hmr: true,
    console: true,
  },
});

const lines = authStartupLines(server.url.origin);
const width = Math.max(...lines.map((line) => line.length));

console.log(`\n┌─ Muzzle Web Console ${"─".repeat(Math.max(0, width - 19))}┐`);
for (const line of lines) {
  console.log(`│ ${line.padEnd(width)} │`);
}
console.log(`│ ${"Mock API · in-memory data".padEnd(width)} │`);
console.log(`└${"─".repeat(width + 2)}┘\n`);
