import type { Database } from "bun:sqlite";
import { existsSync, unlinkSync } from "node:fs";
import { basename, join } from "node:path";
import {
  type AdminIdentity,
  type Auth,
  parseCookie,
  SESSION_COOKIE,
  SESSION_TTL_SECONDS,
  sessionCookie,
} from "../auth";
import type { ServerConfig } from "../config";
import { HttpError } from "../errors";
import { BuildQueue, buildArtifact } from "../services/build";
import {
  createClientCredentials,
  getClientRecord,
  getClientRow,
  getClientRowByName,
  getClientRowByTokenHash,
  incrementDownloads,
  insertClient,
  listClients,
  revokeClient as revokeClientRow,
} from "../services/clients";
import {
  createSecretRow,
  deleteSecretRow,
  getSecretRow,
  getSecretRowByKey,
  listSecrets,
  toSecretRecord,
  updateSecretRow,
} from "../services/secrets";
import { listSessions } from "../services/sessions";
import { getStats } from "../services/stats";
import {
  validateBuildInput,
  validateSecretCreate,
  validateSecretPatch,
} from "../services/validation";
import type { BuildClientResponse, ClientRecord, LoginResponse, SessionResponse } from "../types";
import type { Hub, SocketData } from "../ws";
import { isApiPath, readJsonObject, requestIp } from "./body";
import { empty, errorJson, json, preflight, withCors } from "./response";
import { resolveStaticFile } from "./static";

export interface RouterDeps {
  config: ServerConfig;
  db: Database;
  auth: Auth;
  hub: Hub;
  buildQueue: BuildQueue;
}

const BEARER = /^Bearer\s+(.+)$/i;

export class Router {
  constructor(private readonly deps: RouterDeps) {}

  async handle(req: Request, server: Bun.Server<SocketData>): Promise<Response | undefined> {
    const url = new URL(req.url);

    if (req.method === "OPTIONS") {
      return preflight(this.deps.config, req.headers.get("origin"));
    }

    let response: Response | undefined;
    try {
      if (url.pathname === "/ws") {
        response = await this.handleWebSocket(req, url, server);
        if (!response) return undefined;
      } else if (isApiPath(url.pathname)) {
        response = await this.handleApi(req, url, server);
      } else {
        response = this.handleStatic(req, url);
      }
    } catch (error) {
      response = this.errorResponse(error);
    }

    return withCors(req, response, this.deps.config);
  }

  private async handleApi(
    req: Request,
    url: URL,
    server: Bun.Server<SocketData>,
  ): Promise<Response> {
    const segments = url.pathname.split("/").filter(Boolean);
    const section = segments[1];
    const method = req.method;

    switch (section) {
      case "health":
        if (segments.length === 2 && method === "GET") {
          return json({ ok: true, mock: this.deps.config.buildMock });
        }
        return this.notFoundOrMethod(segments.length === 2, "GET");

      case "auth":
        return this.handleAuth(req, segments, server);

      case "clients":
        return this.handleClients(req, segments);

      case "secrets":
        return this.handleSecrets(req, segments);

      case "sessions":
        if (segments.length === 2 && method === "GET") {
          await this.requireAuth(req);
          return json(this.sessionsFromQuery(url));
        }
        return this.notFoundOrMethod(segments.length === 2, "GET");

      case "stats":
        if (segments.length === 2 && method === "GET") {
          await this.requireAuth(req);
          return json(getStats(this.deps.db, this.deps.hub.connectedClientCount()));
        }
        return this.notFoundOrMethod(segments.length === 2, "GET");

      default:
        return errorJson("Not found.", 404);
    }
  }

  private async handleAuth(
    req: Request,
    segments: string[],
    server: Bun.Server<SocketData>,
  ): Promise<Response> {
    const action = segments[2];

    if (segments.length !== 3) return errorJson("Not found.", 404);

    if (action === "login") {
      if (req.method !== "POST") return this.methodNotAllowed("POST");
      return this.login(req, server);
    }

    if (action === "session") {
      if (req.method !== "GET") return this.methodNotAllowed("GET");
      const identity = await this.requireAuth(req);
      const body: SessionResponse = {
        authenticated: true,
        user: identity.user,
        expiresAt: identity.expiresAt,
      };
      return json(body);
    }

    if (action === "logout") {
      if (req.method !== "POST") return this.methodNotAllowed("POST");
      await this.requireAuth(req);
      const token = this.cookieToken(req);
      if (token) await this.deps.auth.deleteSession(token);
      return json({ ok: true }, 200, { "set-cookie": sessionCookie(req, "", 0) });
    }

    return errorJson("Not found.", 404);
  }

  private async login(req: Request, server: Bun.Server<SocketData>): Promise<Response> {
    const ip = requestIp(server, req);
    const retryAfter = this.deps.auth.rateLimit(ip);

    if (retryAfter !== undefined) {
      return errorJson("Too many sign-in attempts. Try again in a minute.", 429, {
        "retry-after": String(retryAfter),
      });
    }

    const body = await readJsonObject(req);
    const candidate = body.password;

    if (typeof candidate !== "string" || candidate.length === 0) {
      return errorJson("Password is required.", 400);
    }

    if (candidate.length > 512 || !(await this.deps.auth.verifyPassword(candidate))) {
      this.deps.auth.recordFailure(ip);
      return errorJson("Incorrect password.", 401);
    }

    this.deps.auth.clearFailures(ip);
    const { token, identity } = await this.deps.auth.createSession();
    const response: LoginResponse = {
      user: identity.user,
      expiresAt: identity.expiresAt,
    };

    return json(response, 200, {
      "set-cookie": sessionCookie(req, token, SESSION_TTL_SECONDS),
    });
  }

  private async handleClients(req: Request, segments: string[]): Promise<Response> {
    const method = req.method;

    if (segments.length === 2) {
      if (method !== "GET") return this.methodNotAllowed("GET");
      await this.requireAuth(req);
      return json(listClients(this.deps.db, this.deps.hub));
    }

    if (segments.length === 3 && segments[2] === "build") {
      if (method !== "POST") return this.methodNotAllowed("POST");
      await this.requireAuth(req);
      return this.buildClient(req);
    }

    if (segments.length === 3) {
      if (method !== "DELETE") return this.methodNotAllowed("DELETE");
      await this.requireAuth(req);
      const id = decodeSegment(segments[2]);
      await this.revokeClient(id);
      return empty(204);
    }

    if (segments.length === 4) {
      const id = decodeSegment(segments[2]);
      const action = segments[3];

      if (action === "download") {
        if (method !== "GET") return this.methodNotAllowed("GET");
        await this.requireAuth(req);
        return this.downloadClient(id);
      }

      if (action === "revoke") {
        if (method !== "POST") return this.methodNotAllowed("POST");
        await this.requireAuth(req);
        const record = await this.revokeClient(id);
        return json(record);
      }

      if (action === "sessions") {
        if (method !== "GET") return this.methodNotAllowed("GET");
        await this.requireAuth(req);
        const client = getClientRow(this.deps.db, id);
        if (!client) return errorJson("Client not found.", 404);
        return json(listSessions(this.deps.db, { clientId: id, limit: 100 }));
      }
    }

    return errorJson("Not found.", 404);
  }

  private async buildClient(req: Request): Promise<Response> {
    const input = validateBuildInput(await readJsonObject(req));

    if (getClientRowByName(this.deps.db, input.name)) {
      return errorJson(`A client named "${input.name}" already exists.`, 409);
    }

    const credentials = await createClientCredentials(input.name, input.target);
    const createdAt = new Date().toISOString();
    const artifactPath = join(this.deps.config.artifactDir, credentials.fileName);

    const size = await this.deps.buildQueue.run(() =>
      buildArtifact({
        config: this.deps.config,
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
      const row = insertClient(this.deps.db, {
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
        client: getClientRecord(this.deps.db, row.id, this.deps.hub) ?? {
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

  private async downloadClient(id: string): Promise<Response> {
    const row = getClientRow(this.deps.db, id);
    if (!row) return errorJson("Client not found.", 404);
    if (row.revoked_at) {
      return errorJson("This client has been revoked and cannot be downloaded.", 410);
    }
    if (!row.artifact_path) return errorJson("Artifact not found.", 404);

    const file = Bun.file(row.artifact_path);
    if (!(await file.exists())) return errorJson("Artifact not found.", 404);

    incrementDownloads(this.deps.db, id);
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

  private async revokeClient(id: string): Promise<ClientRecord> {
    const row = getClientRow(this.deps.db, id);
    if (!row) throw new HttpError(404, "Client not found.");

    if (revokeClientRow(this.deps.db, id)) {
      this.deps.hub.revokeClient(id);
    }

    const record = getClientRecord(this.deps.db, id, this.deps.hub);
    if (!record) throw new HttpError(404, "Client not found.");
    return record;
  }

  private async handleSecrets(req: Request, segments: string[]): Promise<Response> {
    const method = req.method;

    if (segments.length === 2) {
      if (method === "GET") {
        await this.requireAuth(req);
        return json(listSecrets(this.deps.db));
      }
      if (method === "POST") {
        await this.requireAuth(req);
        return this.createSecret(req);
      }
      return this.methodNotAllowed("GET, POST");
    }

    if (segments.length === 3) {
      const id = decodeSegment(segments[2]);

      if (method === "PATCH") {
        await this.requireAuth(req);
        return this.updateSecret(req, id);
      }

      if (method === "DELETE") {
        await this.requireAuth(req);
        return this.deleteSecret(id);
      }

      return this.methodNotAllowed("PATCH, DELETE");
    }

    return errorJson("Not found.", 404);
  }

  private async createSecret(req: Request): Promise<Response> {
    const input = validateSecretCreate(await readJsonObject(req));

    if (getSecretRowByKey(this.deps.db, input.key)) {
      return errorJson(`A secret with key "${input.key}" already exists.`, 409);
    }

    try {
      const record = toSecretRecord(createSecretRow(this.deps.db, input));
      this.deps.hub.broadcastSecret("secret.created", record);
      return json(record, 201);
    } catch (error) {
      if (error instanceof Error && error.message.includes("UNIQUE constraint failed")) {
        return errorJson(`A secret with key "${input.key}" already exists.`, 409);
      }
      throw error;
    }
  }

  private async updateSecret(req: Request, id: string): Promise<Response> {
    const row = getSecretRow(this.deps.db, id);
    if (!row) return errorJson("Secret not found.", 404);

    const patch = validateSecretPatch(await readJsonObject(req));

    if (patch.key !== undefined && patch.key !== row.key) {
      const existing = getSecretRowByKey(this.deps.db, patch.key);
      if (existing && existing.id !== id) {
        return errorJson(`A secret with key "${patch.key}" already exists.`, 409);
      }
    }

    try {
      const record = toSecretRecord(updateSecretRow(this.deps.db, row, patch));
      this.deps.hub.broadcastSecret("secret.updated", record);
      return json(record);
    } catch (error) {
      if (error instanceof Error && error.message.includes("UNIQUE constraint failed")) {
        return errorJson(`A secret with key "${patch.key ?? row.key}" already exists.`, 409);
      }
      throw error;
    }
  }

  private deleteSecret(id: string): Response {
    const row = getSecretRow(this.deps.db, id);
    if (!row) return errorJson("Secret not found.", 404);

    const record = toSecretRecord(row);
    deleteSecretRow(this.deps.db, id);
    this.deps.hub.broadcastSecret("secret.deleted", record);
    return empty(204);
  }

  private sessionsFromQuery(url: URL) {
    const clientId = url.searchParams.get("clientId") ?? undefined;
    const activeRaw = url.searchParams.get("active");
    const limitRaw = Number(url.searchParams.get("limit") ?? "100");
    const limit = Number.isInteger(limitRaw) ? limitRaw : 100;

    return listSessions(this.deps.db, {
      clientId: clientId || undefined,
      active: activeRaw === "true" ? true : activeRaw === "false" ? false : undefined,
      limit,
    });
  }

  private async handleWebSocket(
    req: Request,
    url: URL,
    server: Bun.Server<SocketData>,
  ): Promise<Response | undefined> {
    if (req.method !== "GET") return this.methodNotAllowed("GET");

    const role = url.searchParams.get("role");

    if (role === "client") {
      const token = url.searchParams.get("token") ?? bearerToken(req);
      const tokenHash = token ? await this.deps.auth.hashToken(token) : null;
      const client = tokenHash ? getClientRowByTokenHash(this.deps.db, tokenHash) : undefined;

      if (!token || !client || client.revoked_at) {
        const upgraded = server.upgrade(req, {
          data: { role: "invalid-client", reason: "invalid_token" },
        });
        return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
      }

      const upgraded = server.upgrade(req, {
        data: {
          role: "client",
          clientId: client.id,
          sessionId: crypto.randomUUID(),
          remoteAddr: requestIp(server, req),
          userAgent: req.headers.get("user-agent"),
        },
      });

      return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
    }

    if (role === "admin") {
      const identity = await this.deps.auth.adminFromRequest(
        req,
        url.searchParams.get("auth_token"),
      );
      if (!identity) return errorJson("Not authenticated.", 401);

      const upgraded = server.upgrade(req, {
        data: { role: "admin", user: identity.user, lastActivity: Date.now() },
      });

      return upgraded ? undefined : errorJson("Expected a WebSocket upgrade request.", 400);
    }

    return errorJson("Unknown WebSocket role.", 400);
  }

  private handleStatic(req: Request, url: URL): Response {
    if (req.method !== "GET" && req.method !== "HEAD") {
      return this.methodNotAllowed("GET, HEAD");
    }

    const file = resolveStaticFile(this.deps.config.staticDir, url.pathname);
    if (!file) return errorJson("Not found.", 404);

    const body = Bun.file(file.path);
    const headers = new Headers({
      "content-type": file.contentType,
      "content-length": String(body.size),
      "cache-control": file.cacheControl,
    });

    if (req.method === "HEAD") return new Response(null, { status: 200, headers });
    return new Response(body, { headers });
  }

  private async requireAuth(req: Request): Promise<AdminIdentity> {
    const identity = await this.deps.auth.sessionFromRequest(req);
    if (!identity) throw new HttpError(401, "Not authenticated.");
    return identity;
  }

  private cookieToken(req: Request): string | undefined {
    return parseCookie(req, SESSION_COOKIE);
  }

  private notFoundOrMethod(pathMatches: boolean, allow: string): Response {
    return pathMatches ? this.methodNotAllowed(allow) : errorJson("Not found.", 404);
  }

  private methodNotAllowed(allow: string): Response {
    return errorJson("Method not allowed.", 405, { allow });
  }

  private errorResponse(error: unknown): Response {
    if (error instanceof HttpError) {
      return errorJson(error.message, error.status, error.headers);
    }

    const message = error instanceof Error ? error.message : String(error);
    console.error(`[muzzle-server] request failed: ${message}`);
    return errorJson("Internal server error.", 500);
  }
}

function decodeSegment(segment: string | undefined): string {
  if (!segment) throw new HttpError(404, "Not found.");
  try {
    return decodeURIComponent(segment);
  } catch {
    throw new HttpError(400, "Malformed URL.");
  }
}

function bearerToken(req: Request): string | undefined {
  const header = req.headers.get("authorization");
  if (!header) return undefined;
  return BEARER.exec(header.trim())?.[1];
}

function removeIfPresent(path: string): void {
  try {
    if (existsSync(path)) unlinkSync(path);
  } catch {
    // Best effort cleanup after a failed insert.
  }
}
