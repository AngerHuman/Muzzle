/**
 * Catalog-wide serialization tests (0.9.7) plus the CR16-12 emitted-schema
 * parity suite: every agent-facing tool advertises standard MCP annotations
 * and an inputSchema DERIVED from its own @muzzle/validator DTO
 * (Dto.toJsonSchema — one source of truth for the advertised shape and the
 * validation boundary, replacing the deleted schema-contract.ts registry).
 * The suite pins the emitted schemas against the captured pre-CR16-12
 * canonical snapshot (emitted-schemas.fixture.ts, with the approved
 * intentional diffs patched in) and proves the advertised schema still
 * agrees with DTO behavior — required keys, accepted properties, unknown-key
 * policy, numeric bounds and the documented clamp/reject leniencies.
 */
import { describe, expect, test } from "bun:test";
import { MAX_CLICK_COORD, MAX_SNAPSHOT_DEPTH } from "@muzzle/protocol/browser-dto";
import { SUDO_REQUEST_LIMITS } from "@muzzle/protocol/sudo";
import { MAX_LIST_ENTRIES } from "@muzzle/protocol/vocabulary";
import { type CompileOptions, collectSchemaMetadata, type ValidatorClass } from "@muzzle/validator";
import {
  ActDto,
  BROWSER_TOOLS,
  BrowserDownloadSaveDto,
  BrowserOpenInputDto,
  BrowserProfileDeleteInputDto,
  BrowserProfilesListInputDto,
  FillSecretDto,
  NavigateDto,
  ReloadDto,
  SessionIdDto,
  SnapshotDto,
} from "./browser";
import { BASE_EMITTED_SCHEMAS } from "./emitted-schemas.fixture";
import { Tool } from "./index";
import { InjectInputDto, InjectSecretTool } from "./inject";
import { ListPagingDto, ListSecretsTool } from "./list";
import {
  CancelOperationInputDto,
  CancelOperationTool,
  WaitForOperationInputDto,
  WaitForOperationTool,
} from "./operations";
import { GetPlainSecretInputDto, GetPlainSecretTool } from "./plain";
import { SudoExecInputDto, SudoExecTool } from "./sudo";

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
  new WaitForOperationTool(stubApi),
  new CancelOperationTool(stubApi),
];

/** The 18 agent-facing tool names (the deleted registry's CATALOG_TOOL_NAMES). */
const TOOL_NAMES = [
  "get_plain_secret",
  "list_secrets",
  "inject_secret",
  "sudo_exec",
  "browser_open",
  "browser_navigate",
  "browser_reload",
  "browser_snapshot",
  "browser_act",
  "browser_fill_secret",
  "browser_screenshot",
  "browser_downloads",
  "browser_download_save",
  "browser_close",
  "browser_profiles_list",
  "browser_profile_delete",
  "wait_for_operation",
  "cancel_operation",
] as const;
type ToolName = (typeof TOOL_NAMES)[number];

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

// --- parity fixtures -----------------------------------------------------------
//
// One fixture per tool: the validation-boundary DTO (exported from the tool
// file) plus valid inputs that TOGETHER exercise every documented property.
// The DTO classes stay the validation boundary (AGENTS.md) and now also own
// the advertised schema (Dto.toJsonSchema); the fixtures let the parity tests
// probe both.

interface ToolParityFixture {
  dto: ValidatorClass<unknown>;
  validInputs: Record<string, unknown>[];
}

const PARITY: Record<ToolName, ToolParityFixture> = {
  get_plain_secret: {
    dto: GetPlainSecretInputDto,
    validInputs: [{ key: "my_token" }, { key: "site_login", field: "username" }],
  },
  list_secrets: {
    dto: ListPagingDto,
    validInputs: [{}, { limit: 10, offset: 5 }],
  },
  inject_secret: {
    dto: InjectInputDto,
    validInputs: [
      { key: "my_token", env: { TOKEN: "value" }, command: "sh" },
      {
        key: "my_token",
        env: { TOKEN: "value" },
        command: "sh",
        args: ["-c", "true"],
        cwd: "/tmp",
      },
    ],
  },
  sudo_exec: {
    dto: SudoExecInputDto,
    validInputs: [
      { command: "id", reason: "check" },
      { command: "id", reason: "check", args: ["-u"], cwd: "/tmp", timeoutMs: 5000 },
    ],
  },
  browser_open: {
    dto: BrowserOpenInputDto,
    validInputs: [{}, { recordVideo: true, profile: "work", autoScreenshot: "on_change" }],
  },
  browser_navigate: {
    dto: NavigateDto,
    validInputs: [
      { sessionId: "s1", url: "https://example.com/" },
      {
        sessionId: "s1",
        url: "https://example.com/",
        waitUntil: "domcontentloaded",
        includeSnapshot: true,
        snapshotMode: "compact",
        includeScreenshot: true,
      },
    ],
  },
  browser_snapshot: {
    dto: SnapshotDto,
    validInputs: [{ sessionId: "s1" }, { sessionId: "s1", mode: "compact", maxDepth: 8 }],
  },
  browser_act: {
    dto: ActDto,
    validInputs: [
      { sessionId: "s1", action: "click", ref: "e12" },
      { sessionId: "s1", action: "fill", ref: "e3", text: "alice" },
      { sessionId: "s1", action: "press", ref: "e3", key: "Enter" },
      { sessionId: "s1", action: "click_at", x: 10, y: 20 },
      // 0.9.19 drag: ref endpoints, coordinate endpoints + the steps hint,
      // and a batched drag item.
      { sessionId: "s1", action: "drag", from: { ref: "e1" }, to: { ref: "e2" } },
      {
        sessionId: "s1",
        action: "drag",
        from: { x: 10, y: 20 },
        to: { x: 30, y: 40 },
        steps: 8,
      },
      {
        sessionId: "s1",
        actions: [{ action: "drag", from: { ref: "e1" }, to: { x: 5, y: 5 }, steps: 4 }],
      },
      { sessionId: "s1", actions: [{ action: "click", ref: "e12" }] },
      {
        sessionId: "s1",
        action: "click",
        ref: "e12",
        includeSnapshot: true,
        snapshotMode: "interactive",
        includeScreenshot: true,
      },
    ],
  },
  browser_reload: {
    dto: ReloadDto,
    validInputs: [
      { sessionId: "s1" },
      {
        sessionId: "s1",
        waitUntil: "domcontentloaded",
        includeSnapshot: true,
        snapshotMode: "compact",
        includeScreenshot: true,
      },
    ],
  },
  browser_fill_secret: {
    dto: FillSecretDto,
    validInputs: [
      { sessionId: "s1", secretKey: "site_login" },
      { sessionId: "s1", secretKey: "site_login", ref: "e3", field: "username" },
    ],
  },
  browser_screenshot: {
    dto: SessionIdDto,
    validInputs: [{ sessionId: "s1" }],
  },
  browser_downloads: {
    dto: SessionIdDto,
    validInputs: [{ sessionId: "s1" }],
  },
  browser_download_save: {
    dto: BrowserDownloadSaveDto,
    validInputs: [
      { sessionId: "s1", artifactId: "a".repeat(32), destPath: "/tmp/out.bin" },
      {
        sessionId: "s1",
        artifactId: "a".repeat(32),
        destPath: "/tmp/out.bin",
        overwrite: true,
      },
    ],
  },
  browser_close: {
    dto: SessionIdDto,
    validInputs: [{ sessionId: "s1" }],
  },
  browser_profiles_list: {
    dto: BrowserProfilesListInputDto,
    validInputs: [{}],
  },
  browser_profile_delete: {
    dto: BrowserProfileDeleteInputDto,
    validInputs: [{ profile: "work" }],
  },
  wait_for_operation: {
    dto: WaitForOperationInputDto,
    validInputs: [
      { operationId: `op_${"a".repeat(48)}` },
      { operationId: `op_${"0123456789abcdef".repeat(3)}`, timeoutMs: 5000 },
    ],
  },
  cancel_operation: {
    dto: CancelOperationInputDto,
    validInputs: [{ operationId: `op_${"a".repeat(48)}` }],
  },
};

/** The emitted inputSchema of one tool's DTO (the advertised shape). */
function schemaOf(name: ToolName): Record<string, unknown> {
  return PARITY[name].dto.toJsonSchema() as Record<string, unknown>;
}

/** The documented property names of one tool's advertised inputSchema. */
function documentedKeys(name: ToolName): string[] {
  const schema = schemaOf(name);
  return Object.keys((schema.properties as Record<string, unknown>) ?? {});
}

/** The unknown-key policy of one tool's DTO, derived from its validateOptions. */
function unknownKeysOf(name: ToolName): "reject" | "strip" {
  const options = PARITY[name].dto.validateOptions as CompileOptions;
  return options.unknownKeys === "reject" ? "reject" : "strip";
}

/** The documentation note carried in the DTO's @JsonSchema class metadata. */
function noteOf(name: ToolName): string {
  const note = collectSchemaMetadata(PARITY[name].dto).classKeywords.note;
  return typeof note === "string" ? note : "";
}

/**
 * The probe universe for the unknown-key tests: every property name any tool
 * documents, plus a key nothing documents. A strict DTO that accepted a key
 * outside its own schema would have to declare it under one of these names to
 * escape detection (a brand-new undeclared-anywhere name is covered by the
 * validInputs coverage test below).
 */
const PROBE_UNIVERSE = [
  ...new Set([...TOOL_NAMES.flatMap((name) => documentedKeys(name)), "zzzUnknownProbe"]),
];

describe("tool catalog serialization (0.9.7)", () => {
  test("the catalog is the 18 agent-facing tools", () => {
    expect(ALL_TOOLS.map((t) => t.name).sort()).toEqual([...TOOL_NAMES].sort());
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
    // 0.10.0 PR 2: get_plain_secret left the read-only set — an approval-gated
    // secret turns the read into a state-changing flow (a Hub-side operation is
    // created and consumed one-shot at claim time).
    expect(readOnly.sort()).toEqual(
      [
        "browser_downloads",
        "browser_profiles_list",
        "browser_snapshot",
        "browser_screenshot",
        "list_secrets",
      ].sort(),
    );
  });

  test("the approval-gated tools (0.10.0 PR 2) advertise non-idempotent, waiting annotations", () => {
    const byName = new Map(ALL_TOOLS.map((tool) => [tool.name, tool]));
    const annotationsOf = (name: string): Record<string, boolean> => {
      const tool = byName.get(name);
      if (tool === undefined) throw new Error(`catalog test: missing tool ${name}`);
      return (tool.toJSON() as unknown as { annotations: Record<string, boolean> }).annotations;
    };

    // get_plain_secret: neither read-only nor idempotent any more.
    expect(annotationsOf("get_plain_secret").readOnlyHint).toBe(false);
    expect(annotationsOf("get_plain_secret").idempotentHint).toBe(false);
    expect(annotationsOf("get_plain_secret").destructiveHint).toBe(false);
    // inject_secret: stays non-read-only and non-idempotent (each approval-gated
    // call creates its own one-shot operation).
    expect(annotationsOf("inject_secret").readOnlyHint).toBe(false);
    expect(annotationsOf("inject_secret").idempotentHint).toBe(false);
    // sudo_exec: unchanged destructive, non-idempotent.
    expect(annotationsOf("sudo_exec").destructiveHint).toBe(true);
    expect(annotationsOf("sudo_exec").idempotentHint).toBe(false);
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

  test("outputSchema stays omitted from toJSON for every tool (0.9.7 decision)", () => {
    for (const tool of ALL_TOOLS) {
      const json = tool.toJSON() as Record<string, unknown>;
      expect("outputSchema" in json, tool.name).toBe(false);
      expect(json.outputSchema, tool.name).toBeUndefined();
    }
  });
});

describe("emitted-schema parity (CR16-12: Dto.toJsonSchema vs DTO behavior)", () => {
  test("every tool advertises its own DTO's emitted schema (reference equality)", () => {
    expect(ALL_TOOLS.map((t) => t.name).sort()).toEqual([...TOOL_NAMES].sort());
    const byName = new Map(ALL_TOOLS.map((tool) => [tool.name, tool]));
    for (const name of TOOL_NAMES) {
      const tool = byName.get(name);
      expect(tool, name).toBeDefined();
      // Reference equality: the tool class reads its schema from the DTO's
      // cached toJsonSchema(), so the advertised shape has exactly one author.
      expect(tool?.inputSchema, name).toBe(PARITY[name].dto.toJsonSchema());
    }
  });

  test("the emitted schemas match the captured pre-CR16-12 canonical snapshot", () => {
    for (const name of TOOL_NAMES) {
      const emitted = canonicalize(PARITY[name].dto.toJsonSchema());
      const fixture = canonicalize(structuredClone(BASE_EMITTED_SCHEMAS[name]));
      applyApprovedDiffs(name, fixture as Record<string, unknown>);
      expect(emitted, name).toEqual(fixture);
    }
  });

  test("every fixture valid input is accepted by its DTO", () => {
    for (const name of TOOL_NAMES) {
      const { dto, validInputs } = PARITY[name];
      for (const input of validInputs) {
        const result = dto.validate(input);
        expect(result.ok, `${name} ${JSON.stringify(input)}`).toBe(true);
      }
    }
  });

  test("required keys match DTO rejection when omitted", () => {
    for (const name of TOOL_NAMES) {
      const { dto, validInputs } = PARITY[name];
      const required = (schemaOf(name).required as string[] | undefined) ?? [];
      for (const key of required) {
        // Some valid input must exercise the required key...
        const carrier = validInputs.find((input) => key in input);
        expect(carrier, `${name}.${key} is required but no valid input carries it`).toBeDefined();
        // ...and omitting it must make the DTO reject.
        const omitted = { ...carrier };
        delete omitted[key];
        const result = dto.validate(omitted);
        expect(result.ok, `${name} without required "${key}"`).toBe(false);
      }
    }
  });

  test("every schema property is accepted by its DTO and no exercised key is undocumented", () => {
    for (const name of TOOL_NAMES) {
      const { validInputs } = PARITY[name];
      const exercised = new Set(validInputs.flatMap((input) => Object.keys(input)));
      const documented = new Set(documentedKeys(name));
      // Every documented property is exercised (and therefore accepted) by a
      // valid input...
      for (const key of documented) {
        expect(exercised.has(key), `${name}.${key} documented but never accepted`).toBe(true);
      }
      // ...and no valid input relies on a key the schema does not document.
      for (const key of exercised) {
        expect(documented.has(key), `${name}.${key} accepted but undocumented`).toBe(true);
      }
    }
  });

  test("unknown keys are rejected on strict tools and stripped on list_secrets, matching the DTO policy", () => {
    for (const name of TOOL_NAMES) {
      const { dto, validInputs } = PARITY[name];
      const probe = { ...validInputs[0], zzzUnknownProbe: 1 };
      const result = dto.validate(probe);
      if (unknownKeysOf(name) === "reject") {
        expect(result.ok, `${name} must reject unknown keys`).toBe(false);
        if (!result.ok) {
          expect(result.issues[0]?.code, name).toBe("unknownKey");
        }
      } else {
        // list_secrets: the documented lenient stripping policy.
        expect(result.ok, `${name} must strip unknown keys`).toBe(true);
        if (result.ok) {
          expect("zzzUnknownProbe" in (result.value as Record<string, unknown>), name).toBe(false);
        }
      }
    }
    // The matrix itself: exactly one lenient tool, everything else strict.
    const lenient = TOOL_NAMES.filter((name) => unknownKeysOf(name) !== "reject");
    expect(lenient).toEqual(["list_secrets"]);
  });

  test("strict DTOs accept no key outside their own schema (cross-catalog probe)", () => {
    for (const name of TOOL_NAMES) {
      if (unknownKeysOf(name) !== "reject") continue; // list_secrets strips; probed above
      const { dto, validInputs } = PARITY[name];
      const documented = new Set(documentedKeys(name));
      for (const key of PROBE_UNIVERSE) {
        if (documented.has(key)) continue;
        const result = dto.validate({ ...validInputs[0], [key]: "probe" });
        expect(result.ok, `${name} must reject the foreign key "${key}"`).toBe(false);
        if (!result.ok) {
          expect(
            result.issues.some((issue) => issue.code === "unknownKey" && issue.path === key),
            `${name} must reject "${key}" as an unknown key`,
          ).toBe(true);
        }
      }
    }
  });

  test("list_secrets keeps its documented leniency: integers pass through, non-integers drop, server owns the clamp", () => {
    const schema = schemaOf("list_secrets");
    // The schema still ADVERTISES the strict shape (additionalProperties:
    // false, 1..MAX bounds) — the leniency is intentional and documented in
    // the DTO's @JsonSchema note, not enforced by tightening the DTO.
    expect(schema.additionalProperties).toBe(false);
    expect(unknownKeysOf("list_secrets")).toBe("strip");
    expect(noteOf("list_secrets")).toContain("Intentional leniency");

    const properties = schema.properties as Record<string, Record<string, unknown>>;
    expect(properties.limit?.minimum).toBe(1);
    expect(properties.limit?.maximum).toBe(MAX_LIST_ENTRIES);
    expect(properties.offset?.minimum).toBe(0);

    // Integers — including out-of-range ones — pass through untouched (the
    // SERVER clamps limit into 1..MAX_LIST_ENTRIES and offset to >= 0).
    for (const input of [{ limit: 0 }, { limit: MAX_LIST_ENTRIES + 1000 }, { offset: -5 }]) {
      const result = ListPagingDto.validate(input);
      expect(result.ok, JSON.stringify(input)).toBe(true);
      if (result.ok) expect(result.value).toEqual(input);
    }
    // Non-integers are dropped (@OmitWhen), never an error.
    for (const input of [{ limit: 1.5 }, { limit: "5" }, { offset: Number.NaN }]) {
      const result = ListPagingDto.validate(input);
      expect(result.ok, JSON.stringify(input)).toBe(true);
      if (result.ok) expect(result.value).toEqual({});
    }
  });

  test("sudo_exec wire bounds in the schema match SUDO_REQUEST_LIMITS and the DTO rejects outside them", () => {
    const properties = schemaOf("sudo_exec").properties as Record<string, Record<string, unknown>>;
    const timeoutMs = properties.timeoutMs;
    expect(timeoutMs?.minimum).toBe(SUDO_REQUEST_LIMITS.minTimeoutMs);
    expect(timeoutMs?.maximum).toBe(SUDO_REQUEST_LIMITS.maxTimeoutMs);
    expect(unknownKeysOf("sudo_exec")).toBe("reject");
    expect(noteOf("sudo_exec")).toContain("Two-stage timeout policy");

    const valid = { command: "id", reason: "check" };
    // Wire out-of-range: rejected at the DTO (the host-budget clamp inside
    // the wire bounds is covered in sudo.test.ts).
    for (const timeoutMs of [
      SUDO_REQUEST_LIMITS.minTimeoutMs - 1,
      SUDO_REQUEST_LIMITS.maxTimeoutMs + 1,
      1500.5,
    ]) {
      const result = SudoExecInputDto.validate({ ...valid, timeoutMs });
      expect(result.ok, `timeoutMs ${timeoutMs}`).toBe(false);
    }
    // The wire bounds themselves are accepted.
    for (const timeoutMs of [SUDO_REQUEST_LIMITS.minTimeoutMs, SUDO_REQUEST_LIMITS.maxTimeoutMs]) {
      const result = SudoExecInputDto.validate({ ...valid, timeoutMs });
      expect(result.ok, `timeoutMs ${timeoutMs}`).toBe(true);
    }
  });

  test("browser_snapshot maxDepth bounds in the schema match MAX_SNAPSHOT_DEPTH and the DTO policy", () => {
    const properties = schemaOf("browser_snapshot").properties as Record<
      string,
      Record<string, unknown>
    >;
    const maxDepth = properties.maxDepth;
    expect(maxDepth?.minimum).toBe(1);
    expect(maxDepth?.maximum).toBe(MAX_SNAPSHOT_DEPTH);

    for (const value of [0, MAX_SNAPSHOT_DEPTH + 1, 1.5]) {
      const result = SnapshotDto.validate({ sessionId: "s1", maxDepth: value });
      expect(result.ok, `maxDepth ${value}`).toBe(false);
    }
    for (const value of [1, MAX_SNAPSHOT_DEPTH]) {
      const result = SnapshotDto.validate({ sessionId: "s1", maxDepth: value });
      expect(result.ok, `maxDepth ${value}`).toBe(true);
    }
  });

  test("inject_secret env stays an open string map while the tool itself stays strict", () => {
    const schema = schemaOf("inject_secret");
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    const env = properties.env;
    // The env map is the one intentionally open object in the catalog.
    expect(env?.additionalProperties).toEqual({ type: "string" });
    expect(schema.additionalProperties).toBe(false);

    // Arbitrary env var names and field values are accepted by the DTO (the
    // Hub owns the env-name policy and the map limit).
    const result = InjectInputDto.validate({
      key: "my_token",
      env: { WEIRD_name_9: "anything", X: "y" },
      command: "sh",
    });
    expect(result.ok).toBe(true);
    // ...but an unknown TOP-LEVEL key is still rejected.
    const strict = InjectInputDto.validate({
      key: "my_token",
      env: { A: "value" },
      command: "sh",
      zzzUnknownProbe: 1,
    });
    expect(strict.ok).toBe(false);
  });

  test("browser_navigate schema descriptions document the 0.9.13 compact-snapshot default (shape unchanged)", () => {
    const schema = schemaOf("browser_navigate");
    const props = schema.properties as Record<
      string,
      { description?: string; enum?: readonly string[] }
    >;
    // The advertised wire shape is untouched: same properties, same enums,
    // same required keys — only the description wording changed.
    expect(Object.keys(props).sort()).toEqual(
      [
        "includeScreenshot",
        "includeSnapshot",
        "sessionId",
        "snapshotMode",
        "url",
        "waitUntil",
      ].sort(),
    );
    expect([...((schema.required as string[] | undefined) ?? [])].sort()).toEqual([
      "sessionId",
      "url",
    ]);
    expect(props.snapshotMode?.enum).toEqual(["full", "compact", "interactive", "diff"]);

    const includeSnapshot = props.includeSnapshot?.description ?? "";
    expect(includeSnapshot).toContain('snapshotMode "compact"');
    expect(includeSnapshot).toContain("includeSnapshot: false");
    expect(includeSnapshot).toContain("includeScreenshot: true");
    expect(includeSnapshot).toContain("suppresses the default snapshot");

    const snapshotMode = props.snapshotMode?.description ?? "";
    expect(snapshotMode).toContain('"compact"');
    expect(snapshotMode).toContain("default");

    const includeScreenshot = props.includeScreenshot?.description ?? "";
    expect(includeScreenshot).toContain("suppresses the default compact snapshot");
    expect(includeScreenshot).toContain("includeSnapshot: true");

    // The note pins the default to the client layer (the DTO and the
    // Hub/Navigator wire contract keep includeSnapshot opt-in).
    expect(noteOf("browser_navigate")).toContain("client layer");
  });

  test("browser_snapshot schema descriptions document the 0.9.16 compact default (shape unchanged)", () => {
    const schema = schemaOf("browser_snapshot");
    const props = schema.properties as Record<
      string,
      { description?: string; enum?: readonly string[] }
    >;
    // The advertised wire shape is untouched: same properties, same enum,
    // same required keys — only the description wording changed.
    expect(Object.keys(props).sort()).toEqual(["maxDepth", "mode", "sessionId"].sort());
    expect(schema.required).toEqual(["sessionId"]);
    expect(props.mode?.enum).toEqual(["full", "compact", "interactive", "diff"]);

    const mode = props.mode?.description ?? "";
    expect(mode).toContain('default "compact"');
    expect(mode).toContain("snapshot_too_large");
    // 0.9.21: the diff mode is documented (opt-in, auto-fallback to compact).
    expect(mode).toContain('"diff"');
    expect(mode).toContain("no-changes header");
    // The truncation footer wording carries the actionable hint.
    expect(mode).toContain("lines omitted to fit budget");
    expect(mode).toContain('browser_snapshot(mode="interactive") or maxDepth to narrow');

    // The note pins the default to the client layer (the DTO and the
    // Hub/Navigator wire contract keep "full" as their default).
    expect(noteOf("browser_snapshot")).toContain("client layer");
  });

  test("browser_reload schema (0.9.19) mirrors navigate WITHOUT a url field", () => {
    const schema = schemaOf("browser_reload");
    const props = schema.properties as Record<
      string,
      { description?: string; enum?: readonly string[] }
    >;
    // Exactly the navigate options minus the target url — the reload
    // re-fetches the CURRENT document, so url is not a reload field.
    expect(Object.keys(props).sort()).toEqual(
      ["includeScreenshot", "includeSnapshot", "sessionId", "snapshotMode", "waitUntil"].sort(),
    );
    expect(props).not.toHaveProperty("url");
    expect(schema.required).toEqual(["sessionId"]);
    expect(schema.additionalProperties).toBe(false);
    expect(props.waitUntil?.enum).toEqual(["load", "domcontentloaded"]);
    expect(props.snapshotMode?.enum).toEqual(["full", "compact", "interactive", "diff"]);
    // The compact-snapshot default is documented as a client-layer default,
    // same wording contract as browser_navigate.
    expect(props.includeSnapshot?.description ?? "").toContain('snapshotMode "compact"');
    expect(noteOf("browser_reload")).toContain("client layer");
    expect(noteOf("browser_reload")).toContain("not_allowed");

    // The DTO enforces the same shape: a url key is an unknown key, and the
    // snapshotMode companion rule (false + mode) is rejected.
    expect(ReloadDto.validate({ sessionId: "s1", url: "https://example.com/" }).ok).toBe(false);
    expect(
      ReloadDto.validate({ sessionId: "s1", includeSnapshot: false, snapshotMode: "compact" }).ok,
    ).toBe(false);
    expect(ReloadDto.validate({ sessionId: "s1", waitUntil: "networkidle" }).ok).toBe(false);
  });

  test("browser_act schema descriptions document the 0.9.21 compact-snapshot default (shape unchanged)", () => {
    const schema = schemaOf("browser_act");
    const props = schema.properties as Record<
      string,
      { description?: string; enum?: readonly string[] }
    >;
    // The advertised wire shape is untouched: same properties, same enums,
    // same required keys — only the description wording changed.
    expect(schema.required).toEqual(["sessionId"]);
    expect(schema.additionalProperties).toBe(false);
    // Mirror of the navigate assertion: the act snapshotMode enum includes
    // the 0.9.21 opt-in "diff" mode.
    expect(props.snapshotMode?.enum).toEqual(["full", "compact", "interactive", "diff"]);

    const includeSnapshot = props.includeSnapshot?.description ?? "";
    expect(includeSnapshot).toContain('snapshotMode "compact"');
    expect(includeSnapshot).toContain("includeSnapshot: false");
    expect(includeSnapshot).toContain("includeScreenshot: true");
    expect(includeSnapshot).toContain("suppresses the default snapshot");
    expect(includeSnapshot).toContain("snapshotMode alone implies includeSnapshot");
    // The reason-code list is unchanged.
    expect(includeSnapshot).toContain("snapshot_too_large");
    expect(includeSnapshot).toContain("snapshot_capture_failed");

    const snapshotMode = props.snapshotMode?.description ?? "";
    expect(snapshotMode).toContain('"compact"');
    expect(snapshotMode).toContain("default");
    expect(snapshotMode).toContain('"diff"');

    const includeScreenshot = props.includeScreenshot?.description ?? "";
    expect(includeScreenshot).toContain("suppresses the default compact snapshot");
    expect(includeScreenshot).toContain("includeSnapshot: true");

    // The note pins the default to the client layer (the DTO and the
    // Hub/Navigator wire contract keep includeSnapshot opt-in).
    expect(noteOf("browser_act")).toContain("client layer");
    expect(noteOf("browser_act")).toContain("opt-in");

    // The DTO still enforces the companion rule: false + mode is rejected.
    expect(
      ActDto.validate({
        sessionId: "s1",
        action: "click",
        ref: "e12",
        includeSnapshot: false,
        snapshotMode: "compact",
      }).ok,
    ).toBe(false);
  });
});

// --- 0.9.18 egress identity: the agent-facing browser_open schema is unchanged ---

describe("browser_open schema contract parity (0.9.18 egress identity)", () => {
  test("the advertised browser_open inputSchema keeps additionalProperties: false and exposes NO egress fields", () => {
    const schema = schemaOf("browser_open");
    expect(schema.additionalProperties).toBe(false);
    const props = Object.keys((schema.properties ?? {}) as Record<string, unknown>).sort();
    // Exactly the pre-0.9.18 agent-facing properties — the exclave's
    // egressLocale/egressTimezone are infrastructure assertions attached to
    // the internal op params, never agent-settable via the MCP schema.
    expect(props).toEqual(["autoScreenshot", "profile", "recordVideo"]);
    for (const leaked of ["egressLocale", "egressTimezone", "locale", "timezone"]) {
      expect(props).not.toContain(leaked);
    }
  });

  test("the browser_open tool DTO rejects the egress fields as unknown keys (strict)", () => {
    // The agent cannot set the egress identity through the tool input: the
    // STRICT DTO (inherited from the shared BrowserOpenProfileFieldsDto base)
    // refuses the infrastructure fields as unknown keys.
    for (const input of [
      { egressLocale: "pl-PL" },
      { egressTimezone: "Europe/Warsaw" },
      { locale: "pl-PL" },
      { timezone: "Europe/Warsaw" },
      { recordVideo: true, egressLocale: "pl-PL", egressTimezone: "Europe/Warsaw" },
    ]) {
      expect(BrowserOpenInputDto.validate(input).ok).toBe(false);
    }
    // The legitimate agent-facing shape still validates.
    expect(
      BrowserOpenInputDto.validate({ recordVideo: true, profile: "work", autoScreenshot: "off" })
        .ok,
    ).toBe(true);
  });
});

// --- CR16-12 snapshot comparison helpers ----------------------------------------

/**
 * Canonical form for schema comparison: object keys sorted recursively and
 * `required` arrays sorted (both are sets semantically, so ordering is not
 * part of the advertised contract).
 */
function canonicalize(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      out[key] =
        key === "required" && Array.isArray(record[key])
          ? [...(record[key] as unknown[])].map(String).sort()
          : canonicalize(record[key]);
    }
    return out;
  }
  return value;
}

/**
 * Approved intentional diffs between the emitted schemas and the captured
 * pre-CR16-12 snapshot, applied to the fixture copy before comparison.
 */
const APPROVED_DIFFS: Record<string, (schema: Record<string, unknown>) => void> = {
  // The emitter derives the coordinate bounds on browser_act's top-level x/y
  // and batch-item x/y from the DTO's @Min(0)/@Max(MAX_CLICK_COORD) — the old
  // hand-written schema omitted them there. The DTO always rejected
  // out-of-range coordinates, so advertising the bounds only makes the schema
  // more accurate (also documented in ActDto's @JsonSchema note).
  browser_act: (schema) => {
    const properties = schema.properties as Record<string, Record<string, unknown>>;
    for (const key of ["x", "y"]) {
      const prop = properties[key];
      if (prop === undefined) continue;
      prop.minimum = 0;
      prop.maximum = MAX_CLICK_COORD;
    }
    const items = properties.actions?.items as Record<string, unknown> | undefined;
    const itemProperties = items?.properties as Record<string, Record<string, unknown>> | undefined;
    for (const key of ["x", "y"]) {
      const prop = itemProperties?.[key];
      if (prop === undefined) continue;
      prop.minimum = 0;
      prop.maximum = MAX_CLICK_COORD;
    }
  },
};

function applyApprovedDiffs(name: ToolName, fixture: Record<string, unknown>): void {
  APPROVED_DIFFS[name]?.(fixture);
}
