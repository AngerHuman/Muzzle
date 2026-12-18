/**
 * The `update.*` ops (`docs/design/self-update.md`).
 *
 * The artifact is fetched over the existing mTLS ops plane rather than a new
 * HTTP endpoint: the certificate that opened the tunnel already names the
 * exclave, so `update.fetch` takes an offset and a length and nothing else —
 * there is no id parameter to tamper with, and an exclave can only ever read
 * the artifact built for its own certificate.
 *
 * The transfer is chunked and pull-based: the exclave asks for the next 48 KiB
 * only after it has written the previous one, so backpressure is the caller's
 * natural pace and the Hub never buffers a whole binary per request.
 *
 * One artifact is thousands of chunk ops, so `update.fetch` runs on its own
 * per-exclave rate window (`UPDATE_FETCH_OPS_PER_WINDOW`) instead of spending
 * the shared tool-ops budget; `update.check` stays on the shared window.
 *
 * A revoked exclave never gets here (the handshake answers 4403), and every
 * answer re-reads the row: a fleet rollback mid-download changes what the next
 * chunk describes, never leaks bytes across exclaves.
 */

import type { Database } from "bun:sqlite";
import {
  MAX_UPDATE_ARTIFACT_BYTES,
  MAX_UPDATE_CHUNK_BYTES,
  type UpdateChunk,
  type UpdateManifest,
} from "@muzzle/protocol/update";
import { IsInt, Max, Min, Validator } from "@muzzle/validator";
import type { ServerConfig } from "../../core/config";
import {
  buildOpsLimits,
  COMPOSE_ERROR_MESSAGES,
  type ExclaveOpsDescriptor,
  type ExclaveOpsHandler,
  type OpOutcome,
  type OpsPeer,
  parseOpId,
  sendOpsError,
  sendOpsOk,
} from "../../core/ops";
import { isRecord } from "../../core/validation";
import { artifactFileFor, manifestFor } from "./update";

class FetchParamsDto extends Validator {
  @Max(MAX_UPDATE_ARTIFACT_BYTES)
  @Min(0)
  @IsInt()
  offset: number;

  @Max(MAX_UPDATE_CHUNK_BYTES)
  @Min(1)
  @IsInt()
  length: number;
}

/** The errors this handler can raise; the shared texts cover the generic three. */
const UPDATE_ERRORS = {
  ...COMPOSE_ERROR_MESSAGES,
  not_found: "No artifact is available for this exclave.",
} as const;

type UpdateErrorCode = keyof typeof UPDATE_ERRORS;

function sendOpOk(conn: OpsPeer, opId: number, result: unknown): OpOutcome {
  sendOpsOk(conn, opId, result);
  return { status: "ok", errorCode: null };
}

function sendOpErr(conn: OpsPeer, opId: number | null, code: UpdateErrorCode): OpOutcome {
  sendOpsError(conn, opId, code, UPDATE_ERRORS[code]);
  return { status: "err", errorCode: code };
}

/** The wire capability list: exactly the methods this handler dispatches. */
export const UPDATE_OPS_METHODS = ["update.check", "update.fetch"] as const;

/**
 * `update.fetch` ops per sliding window, on its own per-exclave window
 * (`methodRateLimits` in `describe()`) instead of the shared tool-ops budget.
 * A chunked artifact is thousands of ops — the current ~109 MiB artifact is
 * ~2229 chunks at `MAX_UPDATE_CHUNK_BYTES` — so the shared window (20 ops by
 * default) would rate-limit every real download. 4096 leaves enough headroom
 * for a client to pull a whole current artifact inside one window while still
 * bounding the method; the client honors `rate_limited`/`retryAfterMs` and
 * retries the same offset, so larger artifacts (up to
 * `MAX_UPDATE_ARTIFACT_BYTES`) still complete. `update.check` stays on the
 * shared window.
 */
export const UPDATE_FETCH_OPS_PER_WINDOW = 4096;

function describe(config: ServerConfig): ExclaveOpsDescriptor {
  return {
    capabilities: [...UPDATE_OPS_METHODS],
    limits: buildOpsLimits(config),
    methodRateLimits: {
      "update.fetch": { limit: UPDATE_FETCH_OPS_PER_WINDOW },
    },
  };
}

async function readChunk(
  path: string,
  sizeBytes: number,
  offset: number,
  length: number,
): Promise<UpdateChunk> {
  const end = Math.min(offset + length, sizeBytes);
  const bytes = new Uint8Array(await Bun.file(path).slice(offset, end).arrayBuffer());
  return {
    offset,
    dataBase64: Buffer.from(bytes).toString("base64"),
    eof: end >= sizeBytes,
    sizeBytes,
  };
}

export function createExclaveUpdateOpsHandler(
  db: Database,
  config: ServerConfig,
): ExclaveOpsHandler {
  return {
    describe: () => describe(config),

    async handle(conn, payload): Promise<OpOutcome> {
      const opId = parseOpId(payload.opId);
      try {
        const method = payload.method;
        const params = payload.params;
        if (opId === null || typeof method !== "string" || !isRecord(params)) {
          return sendOpErr(conn, opId, "bad_request");
        }

        // The tunnel identity is the only authorization input: an exclave can
        // ask for its own release and nothing else.
        const exclaveId = conn.identity.exclaveId;

        if (method === "update.check") {
          const manifest: UpdateManifest | null = await manifestFor({ db }, exclaveId);
          return sendOpOk(conn, opId, { manifest });
        }

        if (method !== "update.fetch") return sendOpErr(conn, opId, "unknown_op");

        const parsed = FetchParamsDto.validate(params);
        if (!parsed.ok) return sendOpErr(conn, opId, "bad_request");

        const artifact = artifactFileFor(db, exclaveId);
        if (!artifact) return sendOpErr(conn, opId, "not_found");

        // An offset past the end is not a chunk: it is a client that lost its
        // place, and answering an empty `eof` chunk would hide that.
        if (parsed.value.offset >= artifact.sizeBytes) {
          return sendOpErr(conn, opId, "bad_request");
        }

        const chunk = await readChunk(
          artifact.path,
          artifact.sizeBytes,
          parsed.value.offset,
          parsed.value.length,
        );
        return sendOpOk(conn, opId, chunk);
      } catch {
        return sendOpErr(conn, opId, "server_error");
      }
    },

    oversize(conn, bytes) {
      sendOpsError(conn, null, "bad_request", COMPOSE_ERROR_MESSAGES.bad_request, {
        reason: "too_large",
        maxBytes: buildOpsLimits(config).maxOpFrameBytes,
        bytes,
      });
    },
  };
}
