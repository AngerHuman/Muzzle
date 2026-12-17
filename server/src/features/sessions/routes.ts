import type { Database } from "bun:sqlite";
import { CoerceNumber, IsInt, IsOptional, OmitWhen, Transform } from "@muzzle/validator";
import { json } from "../../core/http/response";
import type { Router } from "../../core/http/router";
import { compileDto } from "../../core/validation";
import { type Auth, requireAdmin } from "../auth";
import { listSessions } from "./service";

/**
 * The `GET /api/sessions` query as one small DTO (AGENTS.md). A non-integer
 * `limit` is dropped (`@OmitWhen`), never an error: the caller's page default
 * (100) is the soft fallback. `active` maps "true"/"false" to booleans and
 * anything else to absent.
 */
class SessionsQueryDto {
  @IsInt()
  @OmitWhen((value) => typeof value !== "number" || !Number.isInteger(value))
  @CoerceNumber()
  @IsOptional()
  limit?: number;

  @Transform((value: never) => (value === "true" ? true : value === "false" ? false : undefined))
  @IsOptional()
  active?: boolean;

  static readonly validator = compileDto(SessionsQueryDto);
}

export interface SessionRouteDeps {
  db: Database;
  auth: Auth;
}

export function registerSessionRoutes(router: Router, deps: SessionRouteDeps): void {
  router.add("/api/sessions", {
    GET: async (req, ctx) => {
      await requireAdmin(req, deps.auth, ctx.ip);
      return json(sessionsFromQuery(deps.db, ctx.url));
    },
  });
}

function sessionsFromQuery(db: Database, url: URL) {
  // `enclaveId` is the pre-rename spelling; keep it working for one release
  // instead of silently returning the unfiltered list.
  const exclaveId =
    url.searchParams.get("exclaveId") ?? url.searchParams.get("enclaveId") ?? undefined;
  const params = url.searchParams;
  const result = SessionsQueryDto.validator.validate({
    limit: params.get("limit") ?? undefined,
    active: params.get("active") ?? undefined,
  });
  const query = result.ok ? result.value : {};

  return listSessions(db, {
    exclaveId: exclaveId || undefined,
    active: query.active,
    limit: query.limit ?? 100,
  });
}
