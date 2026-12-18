import type { ExecdErrorCode } from "@muzzle/protocol/execd";

/**
 * A typed refusal: the server maps `code` onto the UDS error vocabulary.
 * Extracted from `runner.ts` so the attempt registry can raise the same
 * refusals without a circular import.
 */
export class RunnerError extends Error {
  readonly code: ExecdErrorCode;
  readonly details?: Record<string, unknown>;

  constructor(code: ExecdErrorCode, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = "RunnerError";
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}
