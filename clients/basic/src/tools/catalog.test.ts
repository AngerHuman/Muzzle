/**
 * Catalog-wide serialization tests (0.9.7): every agent-facing tool advertises
 * standard MCP annotations and an inputSchema whose object schemas carry
 * "additionalProperties": false, matching the strict DTO validation.
 */
import { describe, expect, test } from "bun:test";
import { BROWSER_TOOLS } from "./browser";
import { Tool } from "./index";
import { InjectSecretTool } from "./inject";
import { ListSecretsTool } from "./list";
import { GetPlainSecretTool } from "./plain";
import { SudoExecTool } from "./sudo";

// Constructors only store the api (SudoExecTool additionally registers the
// revoke handler), so a minimal stub is enough to serialize the catalog.
const stubApi = { onSudoRevoke: () => {} } as never;
const stubExecd = {} as never;

const ALL_TOOLS: Tool[] = [
  new GetPlainSecretTool(stubApi),
  new ListSecretsTool(stubApi),
  new InjectSecretTool(stubApi),
  ...BROWSER_TOOLS.map((BrowserTool) => new BrowserTool(stubApi)),
  new SudoExecTool(stubApi, stubExecd),
];

/** Recursively collects every object schema node in an inputSchema. */
function objectSchemas(schema: unknown): Record<string, unknown>[] {
  if (typeof schema !== "object" || schema === null || Array.isArray(schema)) return [];
  const node = schema as Record<string, unknown>;
  const out: Record<string, unknown>[] = node.type === "object" ? [node] : [];
  for (const value of Object.values(node)) {
    out.push(...objectSchemas(value));
  }
  return out;
}

describe("tool catalog serialization (0.9.7)", () => {
  test("the catalog is the 15 agent-facing tools", () => {
    expect(ALL_TOOLS.map((t) => t.name).sort()).toEqual(
      [
        "browser_act",
        "browser_close",
        "browser_download_save",
        "browser_downloads",
        "browser_fill_secret",
        "browser_navigate",
        "browser_open",
        "browser_profile_delete",
        "browser_profiles_list",
        "browser_snapshot",
        "browser_screenshot",
        "get_plain_secret",
        "inject_secret",
        "list_secrets",
        "sudo_exec",
      ].sort(),
    );
  });

  test("every tool serializes MCP annotations with all four hints", () => {
    for (const tool of ALL_TOOLS) {
      const json = tool.toJSON() as Record<string, unknown>;
      const annotations = json.annotations as Record<string, unknown> | undefined;
      expect(annotations, tool.name).toBeDefined();
      for (const hint of ["readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"]) {
        expect(typeof annotations?.[hint], `${tool.name}.${hint}`).toBe("boolean");
      }
      expect(typeof annotations?.title, `${tool.name}.title`).toBe("string");
    }
  });

  test("read-only hints match the read-only tool set", () => {
    const readOnly = ALL_TOOLS.filter(
      (t) => (t.toJSON() as { annotations: { readOnlyHint: boolean } }).annotations.readOnlyHint,
    ).map((t) => t.name);
    expect(readOnly.sort()).toEqual(
      [
        "browser_downloads",
        "browser_profiles_list",
        "browser_snapshot",
        "browser_screenshot",
        "get_plain_secret",
        "list_secrets",
      ].sort(),
    );
  });

  test("destructive hints are limited to sudo_exec and browser_profile_delete", () => {
    const destructive = ALL_TOOLS.filter(
      (t) =>
        (t.toJSON() as { annotations: { destructiveHint: boolean } }).annotations.destructiveHint,
    ).map((t) => t.name);
    expect(destructive.sort()).toEqual(["browser_profile_delete", "sudo_exec"].sort());
  });

  test("every object schema in every inputSchema declares additionalProperties", () => {
    for (const tool of ALL_TOOLS) {
      const schemas = objectSchemas(tool.inputSchema);
      expect(schemas.length, tool.name).toBeGreaterThan(0);
      for (const schema of schemas) {
        // The inject_secret `env` map is intentionally open (arbitrary env
        // var names mapped to secret fields); every other object schema is
        // closed, matching the strict DTO unknown-key policy.
        const isEnvMap =
          tool.name === "inject_secret" && typeof schema.additionalProperties === "object";
        if (isEnvMap) continue;
        expect(schema.additionalProperties, `${tool.name} schema`).toBe(false);
      }
    }
  });

  test("a tool without annotations omits the key from toJSON", () => {
    class BareTool extends Tool {
      readonly name = "bare";
      readonly description = "bare tool";
      readonly inputSchema = { type: "object", properties: {} };
      async execute(): Promise<unknown> {
        return {};
      }
    }
    const json = new BareTool(stubApi).toJSON() as Record<string, unknown>;
    expect("annotations" in json).toBe(false);
  });
});
