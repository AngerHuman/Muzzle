import type { Api } from "../api";

export abstract class Tool {
  abstract name: string;
  abstract description: string;

  abstract inputSchema: object;

  // TODO: add a validation based on inputSchema
  abstract execute(input: unknown, signal?: AbortSignal): Promise<unknown>;

  constructor(protected readonly api: Api) {}

  /**
   * Replaces all occurrences of a non-empty secret value in text with [REDACTED].
   */
  protected redactSecret(text: string, secret: string): string {
    if (!secret) return text;
    return text.replaceAll(secret, "[REDACTED]");
  }

  toJSON() {
    return {
      name: this.name,
      description: this.description,
      inputSchema: this.inputSchema,
    };
  }
}
