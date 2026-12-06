import { encodeFrame, FRAME_HEADER_BYTES, frameTypeForPayload } from "@muzzle/protocol/frame";
import { MAX_OP_ID } from "@muzzle/protocol/vocabulary";
import type { Config } from "../config";
import type { ExclaveSession } from "../exclave/session";
import {
  Api,
  assertValidField,
  type SecretListPaging,
  type SecretSummary,
  type SecretSummaryList,
} from ".";

/**
 * Secrets ops over the live exclave TCP session (docs/protocol-v1.md "Ops v1").
 *
 * One `op` frame per call, exactly one `ok`/`err` back, matched by `opId`.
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

    session.onMessage((message) => this.handleMessage(message));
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
    // empty list means a pre-ops welcome that already passed the protocol gate.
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

    const frame = { type: "op", opId, method, params };
    // Encode once: the wire bytes serve both the size check and the send,
    // instead of JSON.stringify-ing the same frame twice.
    const wire = encodeFrame(frameTypeForPayload(frame), frame);
    const frameBytes = wire.length - FRAME_HEADER_BYTES;
    if (frameBytes > limits.maxOpFrameBytes) {
      return Promise.reject(
        new Error(`muzzle: op ${method} exceeds ${limits.maxOpFrameBytes} bytes`),
      );
    }

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(opId);
        reject(new Error(`muzzle: op ${method} timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

      this.pending.set(opId, { resolve, reject, timer });

      if (!this.session.sendWire(wire)) {
        clearTimeout(timer);
        this.pending.delete(opId);
        reject(new Error("muzzle: exclave session lost (send failed)"));
      }
    });
  }

  private handleMessage(message: Record<string, unknown>): void {
    // `opId: null` is a protocol-level failure, not an op-local answer: every
    // pending op is already doomed, so fail them now instead of waiting out
    // their individual deadlines.
    if (message.type === "err" && message.opId === null) {
      this.rejectAll(formatServerError(message));
      return;
    }

    if (message.type !== "ok" && message.type !== "err") return;
    if (typeof message.opId !== "number") return;

    const op = this.pending.get(message.opId);
    if (!op) return; // unknown opId: a stale or foreign answer, ignore it.
    this.pending.delete(message.opId);
    clearTimeout(op.timer);

    if (message.type === "ok") {
      op.resolve(isRecord(message.result) ? message.result : {});
      return;
    }

    // Unknown error codes are rendered verbatim — never branched on locally.
    op.reject(new Error(formatServerError(message)));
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
 * The server registry is additive; unknown codes render verbatim. A frame with
 * no code is malformed, never a real server code.
 */
function formatServerError(message: Record<string, unknown>): string {
  const code =
    typeof message.code === "string" && message.code !== "" ? message.code : "malformed_response";
  const text =
    typeof message.message === "string" && message.message !== ""
      ? message.message
      : "operation failed";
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
