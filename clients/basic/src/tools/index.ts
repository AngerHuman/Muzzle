import type { Api } from "../api";

/**
 * Standard MCP tool annotations (spec 2025-06-18). All hints are optional in
 * the spec; every Muzzle tool sets them explicitly so clients never fall back
 * to the spec defaults (readOnlyHint false, destructiveHint true,
 * idempotentHint false, openWorldHint true).
 */
export interface ToolAnnotations {
  /** Human-readable title for clients that display one. */
  title?: string;
  /** The tool does not modify its environment. */
  readOnlyHint?: boolean;
  /** The tool may perform destructive updates (only meaningful when not read-only). */
  destructiveHint?: boolean;
  /** Repeated calls with the same arguments have no additional effect. */
  idempotentHint?: boolean;
  /** The tool interacts with external entities outside the Muzzle session. */
  openWorldHint?: boolean;
}

export abstract class Tool {
  abstract name: string;
  abstract description: string;

  abstract inputSchema: object;

  /** MCP annotations advertised in tools/list; omitted when undefined. */
  readonly annotations?: ToolAnnotations;

  // Input validation is NOT derived from inputSchema: each tool validates its
  // input with its own @muzzle/validator DTO (AGENTS.md) inside execute();
  // the inputSchema above is only the MCP-advertised shape. The advertised
  // schemas for all 15 tools are owned by ONE contract registry —
  // ./schema-contract.ts (TOOL_SCHEMA_CONTRACTS, F16), which also declares
  // each tool's unknown-key and clamp/reject policy; catalog.test.ts proves
  // schema/DTO parity across the whole catalog.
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

  toJSON() {
    // 0.9.7 decision: NO outputSchema. The result shapes are large,
    // conditional (snapshot/screenshot/download fields ride only when
    // requested) and versioned; advertising them would bloat tools/list —
    // the exact budget this release cuts — while MCP clients rarely
    // validate outputs. Deferred; revisit if a client needs it.
    return {
      name: this.name,
      description: this.description,
      inputSchema: this.inputSchema,
      ...(this.annotations !== undefined ? { annotations: this.annotations } : {}),
    };
  }
}
