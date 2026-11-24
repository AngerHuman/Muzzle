import type { Config } from "../config";
import type { EnclaveSession } from "../enclave/session";
import { Api, type SecretSummary } from ".";

/**
 * Secrets ops over the live enclave WS session (server/README.md §8 "Ops v1").
 *
 * One `op` frame per call, exactly one `ok`/`err` back, matched by `opId`.
 * No caching: every tool call pays a fresh round-trip, and every failure mode
 * (session down, close, timeout) rejects the MCP call instead of queueing.
 */

const DEFAULT_OP_TIMEOUT_MS = 10_000;
const MAX_OP_ID = 2 ** 31 - 1;

interface PendingOp {
  resolve(result: Record<string, unknown>): void;
  reject(error: Error): void;
  timer: ReturnType<typeof setTimeout>;
}

export interface WsApiOptions {
  /** Per-op deadline; flat 10 s by default. */
  timeoutMs?: number;
}

export class WsApi extends Api {
  private nextOpId = 1;
  private readonly pending = new Map<number, PendingOp>();
  private readonly timeoutMs: number;

  constructor(
    config: Config,
    private readonly session: EnclaveSession,
    options: WsApiOptions = {},
  ) {
    super(config);
    this.timeoutMs = options.timeoutMs ?? DEFAULT_OP_TIMEOUT_MS;

    session.onMessage((message) => this.handleMessage(message));
    session.onStateChange((change) => {
      if (change.state === "ready") return;
      const reason =
        change.closeCode !== undefined ? `close ${change.closeCode}` : `state=${change.state}`;
      this.rejectAll(`muzzle: enclave session lost (${reason})`);
    });
  }

  async get(key: string): Promise<string> {
    const result = await this.request("secrets.get", { key });
    return readValue(result, "secrets.get");
  }

  async list(): Promise<SecretSummary[]> {
    const result = await this.request("secrets.list", {});
    const secrets = result.secrets;
    if (!Array.isArray(secrets)) {
      throw new Error("muzzle: secrets.list returned a malformed result");
    }
    return secrets.filter(isSecretSummary);
  }

  async getForInject(
    key: string,
    envVar: string,
    command: string,
    args?: string[],
  ): Promise<string> {
    const params: Record<string, unknown> = { key, envVar, command };
    if (args !== undefined) params.args = args;
    const result = await this.request("secrets.inject", params);
    return readValue(result, "secrets.inject");
  }

  private request(
    method: string,
    params: Record<string, unknown>,
  ): Promise<Record<string, unknown>> {
    const state = this.session.state();
    if (state !== "ready") {
      return Promise.reject(new Error(`muzzle: enclave session down (state=${state})`));
    }
    if (!this.session.hasSecretsProtocol()) {
      return Promise.reject(new Error("muzzle: server has no secrets protocol"));
    }

    const opId = this.nextOpId;
    this.nextOpId = opId >= MAX_OP_ID ? 1 : opId + 1;

    return new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(opId);
        reject(new Error(`muzzle: op ${method} timed out after ${this.timeoutMs}ms`));
      }, this.timeoutMs);

      this.pending.set(opId, { resolve, reject, timer });

      if (!this.session.send({ type: "op", opId, method, params })) {
        clearTimeout(timer);
        this.pending.delete(opId);
        reject(new Error("muzzle: enclave session lost (send failed)"));
      }
    });
  }

  private handleMessage(message: Record<string, unknown>): void {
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
    const code = typeof message.code === "string" ? message.code : "unknown_op";
    const text =
      typeof message.message === "string" && message.message !== ""
        ? message.message
        : "operation failed";
    op.reject(new Error(`muzzle: ${code}: ${text}`));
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
