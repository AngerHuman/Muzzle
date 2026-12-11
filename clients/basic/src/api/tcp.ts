import { MAX_OP_ID } from "@muzzle/protocol/vocabulary";
import type { ErrorMessage } from "@muzzle/wire";
import { encodeWireMessage, MESSAGE_TYPE, Op } from "@muzzle/wire";
import type { Config } from "../config";
import type { ExclaveOpAnswer, ExclaveSession } from "../exclave/session";
import {
  Api,
  assertValidField,
  type SecretListPaging,
  type SecretSummary,
  type SecretSummaryList,
} from ".";

/**
 * Secrets ops over the live exclave TCP session (`docs/design/muzzle-tunnel.md`,
 * the v2 ops plane).
 *
 * One OP message per call, exactly one RESULT/ERROR back, matched by `opId`.
 * No caching: every tool call pays a fresh round-trip, and every failure mode
 * (session down, close, timeout) rejects the MCP call instead of queueing.
 */

const DEFAULT_OP_TIMEOUT_MS = 10_000;

interface PendingOp {
  resolve(result: Record<string, unknown>): void;
  reject(error: Error): void;
  timer: ReturnType<typeof setTimeout>;
}

export interface TcpApiOptions {
  /** Per-op deadline; flat 10 s by default. */
  timeoutMs?: number;
}

export class TcpApi extends Api {
  private nextOpId = 1;
  private readonly pending = new Map<number, PendingOp>();
  private readonly timeoutMs: number;

  constructor(
    config: Config,
    private readonly session: ExclaveSession,
    options: TcpApiOptions = {},
  ) {
    super(config);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_OP_TIMEOUT_MS;

    session.onMessage((answer) => this.handleOpAnswer(answer));
    session.onStateChange((change) => {
      if (change.state === "ready") return;
      const reason =
        change.closeCode !== undefined ? `close ${change.closeCode}` : `state=${change.state}`;
      this.rejectAll(`muzzle: exclave session lost (${reason})`);
    });
  }

  async get(key: string, field?: string): Promise<string> {
    if (field !== undefined) assertValidField(field);
    // An old server ignores the unknown `field` param and answers as if the
    // secret were a text secret; only new servers honour it on typed secrets.
    const params: Record<string, unknown> = { key };
    if (field !== undefined) params.field = field;
    const result = await this.request("secrets.get", params);
    return readValue(result, "secrets.get");
  }

  async list(paging?: SecretListPaging): Promise<SecretSummaryList> {
    const params: Record<string, unknown> = {};
    if (paging?.limit !== undefined) params.limit = paging.limit;
    if (paging?.offset !== undefined) params.offset = paging.offset;
    const result = await this.request("secrets.list", params);
    const secrets = result.secrets;
    if (!Array.isArray(secrets)) {
      throw new Error("muzzle: secrets.list returned a malformed result");
    }
    // `truncated` false-y on a pre-paging server means exactly one page — the
    // whole vault — so the default is derived from the count instead.
    const total = typeof result.total === "number" ? result.total : secrets.length;
    const truncated =
      typeof result.truncated === "boolean" ? result.truncated : total > secrets.length;
    return { secrets: secrets.filter(isSecretSummary), total, truncated };
  }

  async getForInject(
    key: string,
    envVar: string,
    command: string,
    args?: string[],
    field?: string,
  ): Promise<string> {
    if (field !== undefined) assertValidField(field);
    const params: Record<string, unknown> = { key, envVar, command };
    if (args !== undefined) params.args = args;
    if (field !== undefined) params.field = field;
    const result = await this.request("secrets.inject", params);
    return readValue(result, "secrets.inject");
  }

  private request(
    method: string,
    params: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const state = this.session.state();
    if (state !== "ready") {
      return Promise.reject(new Error(`muzzle: exclave session down (state=${state})`));
    }
    if (!this.session.hasSecretsProtocol()) {
      return Promise.reject(new Error("muzzle: server has no secrets protocol"));
    }

    // The catalog is static; the advertised capabilities gate each call. An
    // empty list means a welcome that already passed the protocol gate.
    const capabilities = this.session.capabilities();
    if (capabilities.length > 0 && !capabilities.includes(method)) {
      return Promise.reject(new Error(`muzzle: server does not support ${method}`));
    }

    const limits = this.session.limits();
    if (this.pending.size >= limits.maxConcurrentOps) {
      return Promise.reject(
        new Error(`muzzle: too many concurrent ops (max ${limits.maxConcurrentOps})`),
      );
    }

    const opId = this.nextOpId;
    this.nextOpId = opId >= MAX_OP_ID ? 1 : opId + 1;

    const op = Op.build({ opId, method, params, deadlineMs: this.timeoutMs });
    // The codec body is the op's JSON without the `type` discriminant; measure
    // it before encoding so an oversized frame is denied with the advertised
    // limit — exactly the v1 client's message — instead of the codec's own
    // cap error.
    const bodyBytes = Buffer.byteLength(
      JSON.stringify({ opId, method, params, deadlineMs: this.timeoutMs }),
      "utf8",
    );
    if (bodyBytes > limits.maxOpFrameBytes) {
      return Promise.reject(
        new Error(`muzzle: op ${method} exceeds ${limits.maxOpFrameBytes} bytes`),
      );
    }
    // Encode once here: the wire bytes prove the op is schema-valid before it
    // ever reaches the tunnel (the tunnel re-encodes on send).
    try {
      encodeWireMessage(op);
    } catch (error) {
      return Promise.reject(
        new Error(
          `muzzle: op ${method} could not be encoded ` +
            `(${error instanceof Error ? error.message : String(error)})`,
        ),
      );
    }

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(opId);
        reject(new Error(`muzzle: op ${method} timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

      this.pending.set(opId, { resolve, reject, timer });

      if (!this.session.send(op)) {
        clearTimeout(timer);
        this.pending.delete(opId);
        reject(new Error("muzzle: exclave session lost (send failed)"));
      }
    });
  }

  private handleOpAnswer(answer: ExclaveOpAnswer): void {
    if (answer.type === MESSAGE_TYPE.RESULT) {
      const op = this.pending.get(answer.opId);
      if (!op) return; // unknown opId: a stale or foreign answer, ignore it.
      this.pending.delete(answer.opId);
      clearTimeout(op.timer);
      op.resolve(isRecord(answer.result) ? answer.result : {});
      return;
    }

    // `opId: null` is a protocol-level failure, not an op-local answer: every
    // pending op is already doomed, so fail them now instead of waiting out
    // their individual deadlines.
    if (answer.opId === null) {
      this.rejectAll(formatServerError(answer));
      return;
    }

    const op = this.pending.get(answer.opId);
    if (!op) return; // unknown opId: a stale or foreign answer, ignore it.
    this.pending.delete(answer.opId);
    clearTimeout(op.timer);

    // Unknown error codes are rendered verbatim — never branched on locally.
    op.reject(new Error(formatServerError(answer)));
  }

  private rejectAll(reason: string): void {
    for (const [opId, op] of Array.from(this.pending)) {
      this.pending.delete(opId);
      clearTimeout(op.timer);
      op.reject(new Error(reason));
    }
  }
}

function readValue(result: Record<string, unknown>, method: string): string {
  const value = result.value;
  if (typeof value !== "string") {
    throw new Error(`muzzle: ${method} returned a malformed result`);
  }
  return value;
}

/**
 * The server registry is additive; unknown codes render verbatim. An error
 * without a code is malformed, never a real server code.
 */
function formatServerError(error: ErrorMessage): string {
  const code =
    typeof error.code === "string" && error.code !== "" ? error.code : "malformed_response";
  const text =
    typeof error.message === "string" && error.message !== "" ? error.message : "operation failed";
  return `muzzle: ${code}: ${text}`;
}

function isSecretSummary(value: unknown): value is SecretSummary {
  if (!isRecord(value) || typeof value.key !== "string" || !isRecord(value.modes)) return false;
  const modes = value.modes;
  return (
    typeof modes.plain === "boolean" &&
    typeof modes.inject === "boolean" &&
    typeof modes.rest === "boolean"
  );
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
