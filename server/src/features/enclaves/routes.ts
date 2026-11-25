import type { Database } from "bun:sqlite";
import { basename, join } from "node:path";
import type { ServerConfig } from "../../core/config";
import { HttpError } from "../../core/errors";
import { readJsonObject } from "../../core/http/body";
import { empty, errorJson, json } from "../../core/http/response";
import { decodeParam, type Router } from "../../core/http/router";
import type { ServerCertificate } from "../../core/tls";
import { type Auth, requireAdmin } from "../auth";
import { listSessions } from "../sessions";
import { BuildQueue, buildArtifact, removeIfPresent } from "./build";
import {
  createEnclaveCredentials,
  deleteEnclaveRow,
  getEnclaveRecord,
  getEnclaveRow,
  getEnclaveRowByName,
  incrementDownloads,
  insertEnclave,
  listEnclaves,
  revokeEnclave as revokeEnclaveRow,
  toEnclaveRecord,
} from "./service";
import type { BuildEnclaveResponse, EnclaveRecord, PresenceSource } from "./types";
import { validateBuildInput } from "./validation";

/** The parts of the WS hub the enclaves feature is allowed to use. */
export interface EnclaveRuntime extends PresenceSource {
  revokeEnclave(enclaveId: string): void;
}

export interface EnclaveRouteDeps {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  buildQueue: BuildQueue;
  runtime: EnclaveRuntime;
  /** Server TLS certificate; its PEM is pinned into every built enclave binary. */
  serverCertificate: ServerCertificate;
  /** Bound enclave mTLS TCP port; embedded into every built enclave binary. */
  enclaveTcpPort: number;
}

export function registerEnclaveRoutes(router: Router, deps: EnclaveRouteDeps): void {
  router.add("/api/enclaves", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      return json(listEnclaves(deps.db, deps.runtime));
    },
  });

  router.add("/api/enclaves/build", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      return buildEnclave(req, deps);
    },
  });

  router.add("/api/enclaves/:id/download", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      return downloadEnclave(decodeParam(ctx.params.id), deps);
    },
  });

  router.add("/api/enclaves/:id/revoke", {
    POST: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const record = await revokeEnclave(decodeParam(ctx.params.id), deps);
      return json(record);
    },
  });

  router.add("/api/enclaves/:id/sessions", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const id = decodeParam(ctx.params.id);
      const enclave = getEnclaveRow(deps.db, id);
      if (!enclave) return errorJson("Enclave not found.", 404);
      return json(listSessions(deps.db, { enclaveId: id, limit: 100 }));
    },
  });

  router.add("/api/enclaves/:id", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      const record = getEnclaveRecord(deps.db, decodeParam(ctx.params.id), deps.runtime);
      if (!record) return errorJson("Enclave not found.", 404);
      return json(record);
    },
    DELETE: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      await deleteEnclave(decodeParam(ctx.params.id), deps);
      return empty(204);
    },
  });
}

async function buildEnclave(req: Request, deps: EnclaveRouteDeps): Promise<Response> {
  const input = validateBuildInput(await readJsonObject(req));

  if (getEnclaveRowByName(deps.db, input.name)) {
    return errorJson(`An enclave named "${input.name}" already exists.`, 409);
  }

  const credentials = await createEnclaveCredentials(input.name, input.target);
  const createdAt = new Date().toISOString();
  const artifactPath = join(deps.config.artifactDir, credentials.fileName);

  const size = await deps.buildQueue.run(() =>
    buildArtifact({
      config: deps.config,
      enclaveId: credentials.id,
      name: input.name,
      target: input.target,
      baseUrl: input.baseUrl,
      enclaveTcpPort: deps.enclaveTcpPort,
      clientCert: credentials.clientCert,
      clientKey: credentials.clientKey,
      serverCertPem: deps.serverCertificate.certPem,
      fileName: credentials.fileName,
      createdAt,
    }),
  );

  try {
    const row = insertEnclave(deps.db, {
      id: credentials.id,
      name: input.name,
      tokenHash: credentials.tokenHash,
      tokenPrefix: credentials.tokenPrefix,
      certFingerprint: credentials.certFingerprint,
      baseUrl: input.baseUrl,
      target: input.target,
      artifactPath,
      artifactSize: size,
      createdAt,
    });

    const body: BuildEnclaveResponse = {
      // The row was inserted by this very request, so its presence is empty.
      enclave: toEnclaveRecord(row, deps.runtime.getPresence(row.id)),
      fileName: credentials.fileName,
    };

    return json(body, 201);
  } catch (error) {
    removeIfPresent(artifactPath);
    if (error instanceof Error && error.message.includes("UNIQUE constraint failed")) {
      return errorJson(`An enclave named "${input.name}" already exists.`, 409);
    }
    throw error;
  }
}

async function downloadEnclave(id: string, deps: EnclaveRouteDeps): Promise<Response> {
  const row = getEnclaveRow(deps.db, id);
  if (!row) return errorJson("Enclave not found.", 404);
  if (row.revoked_at) {
    return errorJson("This enclave has been revoked and cannot be downloaded.", 410);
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

async function revokeEnclave(id: string, deps: EnclaveRouteDeps): Promise<EnclaveRecord> {
  const row = getEnclaveRow(deps.db, id);
  if (!row) throw new HttpError(404, "Enclave not found.");

  if (revokeEnclaveRow(deps.db, id)) {
    deps.runtime.revokeEnclave(id);
  }

  const record = getEnclaveRecord(deps.db, id, deps.runtime);
  if (!record) throw new HttpError(404, "Enclave not found.");
  return record;
}

/**
 * Hard delete: the row (sessions cascade), the stored artifact and any live
 * session all go away. Unlike revoke, a rebuilt enclave may reuse the name.
 */
async function deleteEnclave(id: string, deps: EnclaveRouteDeps): Promise<void> {
  const row = getEnclaveRow(deps.db, id);
  if (!row) throw new HttpError(404, "Enclave not found.");

  // Kick the live socket first (no-op without one), then remove the row so
  // the connection cannot re-admit itself during the delete.
  deps.runtime.revokeEnclave(id);
  if (!deleteEnclaveRow(deps.db, id)) throw new HttpError(404, "Enclave not found.");
  if (row.artifact_path) removeIfPresent(row.artifact_path);
}
