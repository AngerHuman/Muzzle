import type { Database } from "bun:sqlite";
import { existsSync, unlinkSync } from "node:fs";
import { basename, join } from "node:path";
import type { ServerConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import { readJsonObject } from "../../core/http/body";
import { empty, errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import { type Auth, requireAdmin } from "../auth";
import { listSessions } from "../sessions";
import { BuildQueue, buildArtifact } from "./build";
import {
  createClientCredentials,
  getClientRecord,
  getClientRow,
  getClientRowByName,
  incrementDownloads,
  insertClient,
  listClients,
  revokeClient as revokeClientRow,
} from "./service";
import type { BuildClientResponse, ClientPresence, ClientRecord } from "./types";
import { validateBuildInput } from "./validation";

/** The parts of the WS hub the clients feature is allowed to use. */
export interface ClientRuntime {
  getPresence(clientId: string): ClientPresence;
  revokeClient(clientId: string): void;
}

export interface ClientRouteDeps {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  buildQueue: BuildQueue;
  runtime: ClientRuntime;
}

export function registerClientRoutes(router: Router, deps: ClientRouteDeps): void {
  router.add("/api/clients", {
    GET: async (req) => {
      await requireAdmin(req, deps.auth);
      return json(listClients(deps.db, deps.runtime));
    },
  });

  router.add("/api/clients/build", {
    POST: async (req) => {
      await requireAdmin(req, deps.auth);
      return buildClient(req, deps);
    },
  });

  router.add("/api/clients/:id/download", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth);
      return downloadClient(decodeParam(ctx.params.id), deps);
    },
  });

  router.add("/api/clients/:id/revoke", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth);
      const record = await revokeClient(decodeParam(ctx.params.id), deps);
      return json(record);
    },
  });

  router.add("/api/clients/:id/sessions", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth);
      const id = decodeParam(ctx.params.id);
      const client = getClientRow(deps.db, id);
      if (!client) return errorJson("Client not found.", 404);
      return json(listSessions(deps.db, { clientId: id, limit: 100 }));
    },
  });

  router.add("/api/clients/:id", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth);
      const record = getClientRecord(deps.db, decodeParam(ctx.params.id), deps.runtime);
      if (!record) return errorJson("Client not found.", 404);
      return json(record);
    },
    DELETE: async (req, ctx) => {
      await requireAdmin(req, deps.auth);
      await revokeClient(decodeParam(ctx.params.id), deps);
      return empty(204);
    },
  });
}

async function buildClient(req: Request, deps: ClientRouteDeps): Promise<Response> {
  const input = validateBuildInput(await readJsonObject(req));

  if (getClientRowByName(deps.db, input.name)) {
    return errorJson(`A client named "${input.name}" already exists.`, 409);
  }

  const credentials = await createClientCredentials(input.name, input.target);
  const createdAt = new Date().toISOString();
  const artifactPath = join(deps.config.artifactDir, credentials.fileName);

  const size = await deps.buildQueue.run(() =>
    buildArtifact({
      config: deps.config,
      clientId: credentials.id,
      name: input.name,
      target: input.target,
      baseUrl: input.baseUrl,
      token: credentials.token,
      fileName: credentials.fileName,
      createdAt,
    }),
  );

  try {
    const row = insertClient(deps.db, {
      id: credentials.id,
      name: input.name,
      tokenHash: credentials.tokenHash,
      tokenPrefix: credentials.tokenPrefix,
      baseUrl: input.baseUrl,
      target: input.target,
      artifactPath,
      artifactSize: size,
      createdAt,
    });

    const body: BuildClientResponse = {
      client: getClientRecord(deps.db, row.id, deps.runtime) ?? {
        id: row.id,
        name: row.name,
        token: `••••••••${row.token_prefix}`,
        baseUrl: row.base_url,
        target: input.target,
        createdAt: row.created_at,
        status: "active",
        sizeBytes: row.artifact_size,
        downloads: row.downloads,
        connected: false,
        activeSessions: 0,
        lastSeenAt: null,
      },
      fileName: credentials.fileName,
    };

    return json(body, 201);
  } catch (error) {
    removeIfPresent(artifactPath);
    if (error instanceof Error && error.message.includes("UNIQUE constraint failed")) {
      return errorJson(`A client named "${input.name}" already exists.`, 409);
    }
    throw error;
  }
}

async function downloadClient(id: string, deps: ClientRouteDeps): Promise<Response> {
  const row = getClientRow(deps.db, id);
  if (!row) return errorJson("Client not found.", 404);
  if (row.revoked_at) {
    return errorJson("This client has been revoked and cannot be downloaded.", 410);
  }
  if (!row.artifact_path) return errorJson("Artifact not found.", 404);

  const file = Bun.file(row.artifact_path);
  if (!(await file.exists())) return errorJson("Artifact not found.", 404);

  incrementDownloads(deps.db, id);
  const fileName = basename(row.artifact_path);
  return new Response(file, {
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(file.size),
      "content-disposition": `attachment; filename="${fileName}"`,
      "cache-control": "no-store",
    },
  });
}

async function revokeClient(id: string, deps: ClientRouteDeps): Promise<ClientRecord> {
  const row = getClientRow(deps.db, id);
  if (!row) throw new HttpError(404, "Client not found.");

  if (revokeClientRow(deps.db, id)) {
    deps.runtime.revokeClient(id);
  }

  const record = getClientRecord(deps.db, id, deps.runtime);
  if (!record) throw new HttpError(404, "Client not found.");
  return record;
}

function removeIfPresent(path: string): void {
  try {
    if (existsSync(path)) unlinkSync(path);
  } catch {
    // Best effort cleanup after a failed insert.
  }
}
