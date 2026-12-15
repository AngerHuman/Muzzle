import type { Api } from "../api";

export abstract class Tool {
  abstract name: string;
  abstract description: string;

  abstract inputSchema: object;

  // TODO: add a validation based on inputSchema
  abstract execute(input: unknown, signal?: AbortSignal): Promise<unknown>;

  constructor(protected readonly api: Api) {}

  /**
   * Replaces all occurrences of each non-empty secret value in text with
   * [REDACTED]. Values are deduplicated, empties dropped and longest-first so
   * a value that contains another is redacted whole.
   */
  protected redactSecrets(text: string, secrets: readonly string[]): string {
    const unique = [...new Set(secrets)].filter((secret) => secret !== "");
    unique.sort((a, b) => Buffer.byteLength(b, "utf8") - Buffer.byteLength(a, "utf8"));
    let out = text;
    for (const secret of unique) {
      out = out.replaceAll(secret, "[REDACTED]");
    }
    return out;
  }

  /**
   * Replaces all occurrences of a non-empty secret value in text with [REDACTED].
   */
  protected redactSecret(text: string, secret: string): string {
    return this.redactSecrets(text, [secret]);
  }

  toJSON() {
    return {
      name: this.name,
      description: this.description,
      inputSchema: this.inputSchema,
    };
  }
}
