/**
 * F16 — the single owner of the MCP input-schema contract for all 18
 * agent-facing tools (SSOT/DRY).
 *
 * Every tool's advertised `inputSchema` lives in TOOL_SCHEMA_CONTRACTS below;
 * the tool classes reference their entry instead of inlining a schema, so the
 * advertised shape has exactly one author. The registry also declares each
 * tool's unknown-key and out-of-range policy next to the schema it describes.
 * The @muzzle/validator DTO in each tool file remains the validation boundary
 * (AGENTS.md) — this module deliberately does NOT derive or compile schemas
 * from the DTOs (decorator closures, @Custom predicates and cross-field rules
 * make that high-risk); catalog.test.ts proves schema/DTO parity instead.
 *
 * Clamp/reject/unknown-key semantics matrix (ticket 92c42) — what the
 * advertised schema says vs what the DTO actually does:
 *
 * - list_secrets (LENIENT, intentional): ListPagingDto strips unknown keys
 *   (default validate options) and drops non-integer limit/offset
 *   (@OmitWhen), while integers — including out-of-range ones — pass through
 *   untouched; the SERVER clamps limit into 1..MAX_LIST_ENTRIES and offset
 *   to >= 0 (server/src/features/secrets/service.ts, listSecretSummaries).
 *   The schema advertises additionalProperties:false and 1..MAX_LIST_ENTRIES
 *   bounds that are stricter than the DTO on purpose: tightening the DTO
 *   would break existing callers, so the leniency is documented here and in
 *   the contract note instead of being enforced.
 * - sudo_exec (strict, two-stage): timeoutMs outside the wire
 *   SUDO_REQUEST_LIMITS is REJECTED at the DTO (@Min/@Max); an in-range value
 *   above the host's budget is CLAMPED to the host budget in
 *   clients/basic/src/tools/sudo.ts execute(). Unknown keys are rejected.
 * - get_plain_secret, inject_secret and all 12 browser tools (strict):
 *   unknown keys are rejected (STRICT_VALIDATE_OPTIONS) and out-of-range or
 *   malformed values are rejected at the DTO. Documented exceptions:
 *   inject_secret.env is an open string map (arbitrary names and values; the
 *   Hub owns the env-name policy and the MAX_INJECT_ENV_FIELDS map limit),
 *   browser_act's exactly-one-of action/actions mode rule and the per-action
 *   companion rules are enforced by the shared DTO beyond the advertised
 *   `required` list, and browser_fill_secret's ref-requires-field rule is
 *   enforced in execute(), not by the DTO.
 *
 * `outputSchema` stays omitted from Tool.toJSON() (0.9.7 decision, see
 * clients/basic/src/tools/index.ts); catalog.test.ts asserts it remains
 * undefined for every tool.
 */

import {
  BROWSER_PROFILE_NAME_MESSAGE,
  MAX_CLICK_COORD,
  MAX_DRAG_STEPS,
  MAX_SNAPSHOT_DEPTH,
} from "@muzzle/protocol/browser-dto";
import { OPERATION_LIMITS } from "@muzzle/protocol/operations";
import { SUDO_REQUEST_LIMITS } from "@muzzle/protocol/sudo";
import { MAX_INJECT_ENV_FIELDS, MAX_LIST_ENTRIES } from "@muzzle/protocol/vocabulary";

/** How a tool's DTO treats input keys absent from the schema's `properties`. */
export type UnknownKeysPolicy = "reject" | "strip";

/**
 * What happens to a value outside the advertised bounds:
 * - "reject" — the DTO refuses it (strict tools);
 * - "passthrough" — the DTO lets it through and a downstream owner clamps it
 *   (list_secrets integers: the server clamps into 1..MAX_LIST_ENTRIES);
 * - "drop" — the DTO silently drops the invalid value (@OmitWhen).
 */
export type OutOfRangePolicy = "reject" | "passthrough" | "drop";

/**
 * The contract one tool advertises over MCP: its inputSchema plus the
 * validation policy the DTO actually enforces. `unknownKeys` and
 * `outOfRange` are asserted against real DTO behavior in catalog.test.ts.
 */
export interface ToolSchemaContract {
  /** The MCP-advertised inputSchema (JSON Schema subset). */
  readonly inputSchema: {
    readonly type: "object";
    readonly properties?: Record<string, unknown>;
    readonly required?: readonly string[];
    readonly additionalProperties: false | { readonly type: string };
  };
  /** Unknown-key policy of the tool's DTO. */
  readonly unknownKeys: UnknownKeysPolicy;
  /** Out-of-range value policy of the tool's DTO. */
  readonly outOfRange: OutOfRangePolicy;
  /** Documents intentional leniency or rules the schema cannot express. */
  readonly note?: string;
}

/**
 * Defines one tool's schema contract. Runs a static sanity check at module
 * load (registration stays static and fast): every `required` key must be a
 * documented property, and the top-level schema must declare its
 * additionalProperties policy.
 */
export function defineToolContract<const C extends ToolSchemaContract>(contract: C): C {
  const schema = contract.inputSchema;
  const properties = schema.properties ?? {};
  for (const key of schema.required ?? []) {
    if (!(key in properties)) {
      throw new Error(`schema-contract: required key "${key}" is not in properties`);
    }
  }
  if (schema.additionalProperties === undefined) {
    throw new Error("schema-contract: top-level additionalProperties must be declared");
  }
  return contract;
}

/** The 18 agent-facing tool names; the registry must cover every one. */
export const CATALOG_TOOL_NAMES = [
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
export type CatalogToolName = (typeof CATALOG_TOOL_NAMES)[number];

// --- shared schema builders (DRY: identical wording, one author) --------------

/** The `sessionId` property, identical on every browser tool that takes it. */
const SESSION_ID_PROPERTY = {
  type: "string",
  description: "Session id from browser_open",
} as const;

/** The inputSchema shared by the sessionId-only browser tools. */
function sessionIdOnlyInputSchema() {
  return {
    type: "object",
    properties: { sessionId: SESSION_ID_PROPERTY },
    required: ["sessionId"],
    additionalProperties: false,
  } as const;
}

/**
 * One drag endpoint property (`from`/`to`, 0.9.19): an object taking EXACTLY
 * one of `ref` or `x`+`y` (the exactly-one-of rule is enforced by the shared
 * BrowserDragEndpointDto beyond what the flat schema can express).
 */
function dragEndpointProperty(description: string) {
  return {
    type: "object",
    properties: {
      ref: {
        type: "string",
        description:
          "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); exactly one of ref or x+y per endpoint",
      },
      x: {
        type: "integer",
        minimum: 0,
        maximum: MAX_CLICK_COORD,
        description: "Viewport pixel x (top-left origin); exactly one of ref or x+y per endpoint",
      },
      y: {
        type: "integer",
        minimum: 0,
        maximum: MAX_CLICK_COORD,
        description: "Viewport pixel y (top-left origin); exactly one of ref or x+y per endpoint",
      },
    },
    additionalProperties: false,
    description,
  } as const;
}

// --- the registry -------------------------------------------------------------

/**
 * The single input-schema contract registry for the whole catalog. Keys are
 * checked at compile time against CATALOG_TOOL_NAMES (a missing or extra tool
 * is a type error); catalog.test.ts additionally asserts that every tool
 * class advertises exactly its registry entry.
 */
export const TOOL_SCHEMA_CONTRACTS = {
  get_plain_secret: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        key: {
          type: "string",
          description: "Key of the secret to get",
        },
        field: {
          type: "string",
          description:
            'Field of a typed secret (e.g. "username", "password" for a login; "number" for a card); required for login/card secrets, omit for text/note',
        },
      },
      required: ["key"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO: unknown keys and malformed key/field shapes are rejected before any round-trip. 0.10.0 PR 2: an approval-gated secret (require_approval) answers waiting_human with an operationId — the tool waits briefly inline, then returns the structured waiting_human result; the value is revealed only at operations.claim (poll wait_for_operation). The tool is therefore neither read-only nor idempotent.",
  }),

  list_secrets: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        limit: {
          type: "integer",
          minimum: 1,
          maximum: MAX_LIST_ENTRIES,
          description: `Page size (1..${MAX_LIST_ENTRIES}); the server clamps out-of-range values`,
        },
        offset: {
          type: "integer",
          minimum: 0,
          description: "Rows to skip, sorted by key; the server clamps negatives to 0",
        },
      },
      additionalProperties: false,
    },
    unknownKeys: "strip",
    outOfRange: "passthrough",
    note: "Intentional leniency (do not tighten): ListPagingDto strips unknown keys, drops non-integer limit/offset (@OmitWhen) and lets integers — including out-of-range ones — pass through; the SERVER clamps limit into 1..MAX_LIST_ENTRIES and offset to >= 0 (server/src/features/secrets/service.ts). The advertised additionalProperties:false and bounds are deliberately stricter than the DTO so existing callers keep working.",
  }),

  inject_secret: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        key: {
          type: "string",
          description: "Key of the secret to inject",
        },
        env: {
          type: "object",
          additionalProperties: { type: "string" },
          description:
            'Map of environment variable name to secret field, e.g. {USER: "username", PASS: "password"}. ' +
            `All entries are revealed from the same secret in one atomic call; at most ${MAX_INJECT_ENV_FIELDS} entries.`,
        },
        command: {
          type: "string",
          description: "Executable or command name to run",
        },
        args: {
          type: "array",
          items: { type: "string" },
          description: "Arguments to pass to the command",
        },
        cwd: {
          type: "string",
          description: "Optional working directory",
        },
      },
      required: ["key", "env", "command"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO, with one open map: env accepts arbitrary string values (the Hub owns the env-name policy, the field names and the MAX_INJECT_ENV_FIELDS map limit; nothing is spawned until it answers). 0.10.0 PR 2: an approval-gated secret answers waiting_human with an operationId — the tool stores the NON-SECRET continuation context (command/args/cwd/env field mapping) in the module-level PendingContinuationMap and waits briefly inline; a missing map entry at claim time fails closed with continuation_lost WITHOUT claiming (spawn params are never reconstructed from Hub details_json).",
  }),

  sudo_exec: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        command: {
          type: "string",
          description: "Executable or command name to run (no shell, no path traversal)",
        },
        args: {
          type: "array",
          items: { type: "string" },
          description: "Arguments passed to the command directly (no shell)",
        },
        cwd: {
          type: "string",
          description: "Optional working directory",
        },
        reason: {
          type: "string",
          description: "Why this command must run; recorded in the audit log",
        },
        timeoutMs: {
          type: "integer",
          minimum: SUDO_REQUEST_LIMITS.minTimeoutMs,
          maximum: SUDO_REQUEST_LIMITS.maxTimeoutMs,
          description: `Execution budget in ms; values outside ${SUDO_REQUEST_LIMITS.minTimeoutMs}..${SUDO_REQUEST_LIMITS.maxTimeoutMs} are rejected, the grant is clamped to the host's budget`,
        },
      },
      required: ["command", "reason"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Two-stage timeout policy: timeoutMs outside the wire SUDO_REQUEST_LIMITS is rejected at the DTO; an in-range value above the host's budget is clamped to the host budget in tools/sudo.ts execute(). Unknown keys are rejected. 0.10.0 PR 2: the approve policy answers waiting_human with an operationId — the tool waits briefly inline (abortable, ~5 s) and either claims seamlessly via operations.claim or returns the structured waiting_human result (poll wait_for_operation); a transport failure on sudo.request fails closed with sudo_transport_lost (the grant is one-shot, never re-minted).",
  }),

  browser_open: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        recordVideo: {
          type: "boolean",
          description:
            "Opt-in (default off): record the session as a .webm artifact; browser_close returns a metadata-only descriptor (bytes never fetchable by the agent over MCP). Discarded at close when a password was filled via browser_fill_secret",
        },
        profile: {
          type: "string",
          description: `Optional persistent profile name (${BROWSER_PROFILE_NAME_MESSAGE}). Browsing data survives browser_close and is restored on the next open with the same name. Recommended: one profile per credential set or site identity.`,
        },
        autoScreenshot: {
          type: "string",
          enum: ["off", "on_change"],
          description:
            'Optional (default "off"): "on_change" attaches a bounded inline JPEG (<= 96 KiB base64, password inputs masked) to navigate/act results — deduplicated by frame hash (screenshotUnchanged) and suppressed with screenshotOmitted "sensitive_page" while a filled password is armed',
        },
      },
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO (policy inherited from the shared BrowserOpenProfileFieldsDto base): unknown keys and malformed profile/autoScreenshot values are rejected.",
  }),

  browser_navigate: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        sessionId: SESSION_ID_PROPERTY,
        url: {
          type: "string",
          description: "https:// URL to navigate to",
        },
        waitUntil: {
          type: "string",
          enum: ["load", "domcontentloaded"],
          description:
            'Optional wait condition: "load" (default) or "domcontentloaded" (faster on heavy pages — resolves when the HTML is parsed)',
        },
        includeSnapshot: {
          type: "boolean",
          description:
            'Optional (default true with snapshotMode "compact" when both includeSnapshot and includeScreenshot are omitted): the post-navigation aria snapshot rides in the result so refs arrive in the same round-trip — opt out with includeSnapshot: false (zero snapshot overhead). includeScreenshot: true suppresses the default snapshot unless includeSnapshot: true is passed explicitly; snapshotMode alone implies includeSnapshot. If the capture fails, the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed) instead of failing the navigation',
        },
        snapshotMode: {
          type: "string",
          enum: ["full", "compact", "interactive", "diff"],
          description:
            'Optional mode for the included snapshot: "compact" (the default for both the default capture and an explicit includeSnapshot: true), "interactive", "full" or "diff" (0.9.21 opt-in: only the lines changed since the previous snapshot in this session, auto-falling back to "compact" when no baseline exists or the diff would not save bytes) — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). The inline snapshot is capped at ~128 KiB (the standalone browser_snapshot gets the full ~256 KiB result budget); "compact"/"interactive" fit large pages to that cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker when needed (refs and challenge iframes preserved); "full" gives the complete tree or fails with snapshot_too_large. Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
        },
        includeScreenshot: {
          type: "boolean",
          description:
            "Optional (default false): also attach a bounded inline JPEG (<= 96 KiB base64, password inputs masked) as an image content block — a one-round-trip visual check that suppresses the default compact snapshot unless includeSnapshot: true is passed explicitly. Never fails the navigation — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
        },
      },
      required: ["sessionId", "url"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO over the shared BrowserNavigateFieldsDto: unknown keys rejected; the snapshotMode companion rule (an explicit includeSnapshot:false with a mode) is rejected by the shared DTO. The compact-snapshot default (0.9.13) is resolved in the tool's execute() on the MCP client layer only — the DTO and the Hub/Navigator wire contract keep includeSnapshot opt-in.",
  }),

  browser_reload: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        sessionId: SESSION_ID_PROPERTY,
        waitUntil: {
          type: "string",
          enum: ["load", "domcontentloaded"],
          description:
            'Optional wait condition: "load" (default) or "domcontentloaded" (faster on heavy pages — resolves when the HTML is parsed)',
        },
        includeSnapshot: {
          type: "boolean",
          description:
            'Optional (default true with snapshotMode "compact" when both includeSnapshot and includeScreenshot are omitted): the post-reload aria snapshot rides in the result so refs arrive in the same round-trip — opt out with includeSnapshot: false (zero snapshot overhead). includeScreenshot: true suppresses the default snapshot unless includeSnapshot: true is passed explicitly; snapshotMode alone implies includeSnapshot. If the capture fails, the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed) instead of failing the reload',
        },
        snapshotMode: {
          type: "string",
          enum: ["full", "compact", "interactive", "diff"],
          description:
            'Optional mode for the included snapshot: "compact" (the default for both the default capture and an explicit includeSnapshot: true), "interactive", "full" or "diff" (0.9.21 opt-in: only the lines changed since the previous snapshot in this session, auto-falling back to "compact" when no baseline exists or the diff would not save bytes) — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). The inline snapshot is capped at ~128 KiB (the standalone browser_snapshot gets the full ~256 KiB result budget); "compact"/"interactive" fit large pages to that cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker when needed (refs and challenge iframes preserved); "full" gives the complete tree or fails with snapshot_too_large. Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
        },
        includeScreenshot: {
          type: "boolean",
          description:
            "Optional (default false): also attach a bounded inline JPEG (<= 96 KiB base64, password inputs masked) as an image content block — a one-round-trip visual check that suppresses the default compact snapshot unless includeSnapshot: true is passed explicitly. Never fails the reload — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
        },
      },
      required: ["sessionId"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO over the shared BrowserReloadFieldsDto (0.9.19): unknown keys rejected — url is deliberately NOT a reload field (the reload re-fetches the CURRENT document; the Hub rejects a non-HTTPS current document with not_allowed before reloading). The snapshotMode companion rule (an explicit includeSnapshot:false with a mode) is rejected by the shared DTO. The compact-snapshot default mirrors browser_navigate (0.9.13) and is resolved in the tool's execute() on the MCP client layer only — the DTO and the Hub/Navigator wire contract keep includeSnapshot opt-in. NOT retryable: a timeout may mean the reload already applied — take a fresh snapshot before retrying.",
  }),

  browser_snapshot: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        sessionId: SESSION_ID_PROPERTY,
        mode: {
          type: "string",
          enum: ["full", "compact", "interactive", "diff"],
          description:
            'Optional snapshot mode (default "compact" at this MCP tool layer; the Hub/Navigator wire default remains "full"). "compact" (prunes empty wrappers/chains, truncates long static text) and "interactive" (only actionable controls plus minimal named context; empty when the page has no interactive elements — fall back to "compact"/"full" for static content) FIT large pages to the budget: they tighten further and, when still over, truncate the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker, always preserving refs and ref-carrying challenge iframes. "full" is the verbatim opt-in and stays strict: on large pages it can exceed the size budget and fail with snapshot_too_large. "diff" (0.9.21, opt-in) returns only the lines changed since the previous snapshot in this session — unchanged runs collapse to \'- ... [N unchanged lines]\', removed lines are never shown (no stale refs), an unchanged page answers a short no-changes header, and it auto-falls back to "compact" on the first capture, after a navigation or URL change, or when the diff would not save bytes. Refs are preserved verbatim in every mode',
        },
        maxDepth: {
          type: "integer",
          minimum: 1,
          maximum: MAX_SNAPSHOT_DEPTH,
          description:
            "Optional depth cap (top-level nodes are depth 1); clipped children are replaced by a '- ... [truncated]' marker",
        },
      },
      required: ["sessionId"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: 'Strict DTO over the shared BrowserSnapshotFieldsDto: maxDepth outside 1..MAX_SNAPSHOT_DEPTH is rejected at the DTO, matching the advertised bounds. The compact-mode default (0.9.16) is resolved in the tool\'s execute() on the MCP client layer only — the DTO and the Hub/Navigator wire contract keep "full" as their default.',
  }),

  browser_act: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        sessionId: SESSION_ID_PROPERTY,
        action: {
          type: "string",
          enum: ["click", "fill", "type", "press", "click_at", "drag"],
          description:
            "The action to perform (single-action mode; mutually exclusive with actions[]). Browser-chrome shortcuts are refused with act_native_shortcut, native picker controls with act_native_control",
        },
        ref: {
          type: "string",
          description:
            "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); required for click/fill/type/press, not allowed for click_at or drag",
        },
        text: {
          type: "string",
          description: "Text for fill/type actions",
        },
        key: {
          type: "string",
          description: "Key name for press (e.g. Enter, Tab)",
        },
        x: {
          type: "integer",
          description:
            "Viewport pixel x for click_at (top-left origin); required for click_at only",
        },
        y: {
          type: "integer",
          description:
            "Viewport pixel y for click_at (top-left origin); required for click_at only",
        },
        from: dragEndpointProperty(
          "Drag source endpoint (drag action only, 0.9.19): an object with exactly one of ref or x+y; forbidden for every other action",
        ),
        to: dragEndpointProperty(
          "Drag destination endpoint (drag action only, 0.9.19): an object with exactly one of ref or x+y; forbidden for every other action",
        ),
        steps: {
          type: "integer",
          minimum: 1,
          maximum: MAX_DRAG_STEPS,
          description: `Optional drag trajectory hint (drag action only, 0.9.19), 1..${MAX_DRAG_STEPS} (runtime default 8); forbidden for every other action`,
        },
        actions: {
          type: "array",
          description:
            "Batched mode (mutually exclusive with the single-action fields): 1-16 actions executed in order in one round-trip, stopping at the first error, dialog or popup; the result carries per-action statuses plus the final page state. Items follow the single-action companion rules (click needs ref; fill/type need ref+text; press needs ref+key; click_at needs x+y only; drag needs from+to and no top-level ref/text/key/x/y)",
          items: {
            type: "object",
            properties: {
              action: {
                type: "string",
                enum: ["click", "fill", "type", "press", "click_at", "drag"],
              },
              ref: { type: "string" },
              text: { type: "string" },
              key: { type: "string" },
              x: { type: "integer" },
              y: { type: "integer" },
              from: dragEndpointProperty("Drag source endpoint (drag items only)"),
              to: dragEndpointProperty("Drag destination endpoint (drag items only)"),
              steps: { type: "integer", minimum: 1, maximum: MAX_DRAG_STEPS },
            },
            required: ["action"],
            additionalProperties: false,
          },
        },
        includeSnapshot: {
          type: "boolean",
          description:
            'Optional (default true with snapshotMode "compact" when both includeSnapshot and includeScreenshot are omitted): the bounded post-action aria snapshot rides in the result so fresh refs arrive in the same round-trip — opt out with includeSnapshot: false (zero snapshot overhead, e.g. fire-and-forget actions). includeScreenshot: true suppresses the default snapshot unless includeSnapshot: true is passed explicitly; snapshotMode alone implies includeSnapshot. A capture problem never fails the action; the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed)',
        },
        snapshotMode: {
          type: "string",
          enum: ["full", "compact", "interactive", "diff"],
          description:
            'Optional mode for the included snapshot: "compact" (the default for both the default capture and an explicit includeSnapshot: true), "interactive", "full" or "diff" (0.9.21 opt-in: only the lines changed since the previous snapshot in this session, auto-falling back to "compact" when no baseline exists or the diff would not save bytes) — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). The inline snapshot is capped at ~128 KiB; "compact"/"interactive" fit large pages to that cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker when needed (refs and challenge iframes preserved). Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
        },
        includeScreenshot: {
          type: "boolean",
          description:
            "Optional (default false): also attach a bounded inline JPEG (<= 96 KiB base64, password inputs masked) as an image content block after the final action — a one-round-trip visual check that suppresses the default compact snapshot unless includeSnapshot: true is passed explicitly. Never fails the action — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
        },
      },
      required: ["sessionId"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO over the shared BrowserActInputDto. Rules the flat schema cannot express, all enforced by the DTO: exactly one of action/actions (the mode rule), the per-action companion rules (click needs ref and no x/y; fill/type need ref+text; press needs ref+key; click_at needs x+y only; drag needs from+to endpoints with exactly one of ref or x+y each, plus no top-level ref/text/key/x/y; every other action forbids from/to/steps), the 1..MAX_BATCH_ACTIONS batch cap, the 0..MAX_CLICK_COORD coordinate bounds and the 1..MAX_DRAG_STEPS steps bound (the coordinate/steps bounds are advertised as schema minimum/maximum on the nested endpoint/steps properties but not on the top-level x/y). The compact-snapshot default (0.9.21) is resolved in the tool's execute() on the MCP client layer only — the DTO and the Hub/Navigator wire contract keep includeSnapshot opt-in.",
  }),

  browser_fill_secret: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        sessionId: SESSION_ID_PROPERTY,
        secretKey: {
          type: "string",
          description: "Key of the login secret to fill from (see list_secrets)",
        },
        ref: {
          type: "string",
          description: "Optional snapshot ref to target a specific input; requires field",
        },
        field: {
          type: "string",
          enum: ["username", "password"],
          description: "Which field to fill when ref is given (username or password)",
        },
      },
      required: ["sessionId", "secretKey"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO; the ref-requires-field companion rule is enforced in execute() (after DTO validation), not by the DTO itself.",
  }),

  browser_screenshot: defineToolContract({
    inputSchema: sessionIdOnlyInputSchema(),
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO (SessionIdDto): unknown keys and malformed sessionId are rejected.",
  }),

  browser_downloads: defineToolContract({
    inputSchema: sessionIdOnlyInputSchema(),
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO (SessionIdDto): unknown keys and malformed sessionId are rejected.",
  }),

  browser_download_save: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        sessionId: SESSION_ID_PROPERTY,
        artifactId: {
          type: "string",
          description:
            "Download artifact id (32 lowercase hex) from browser_downloads or a navigate/act result",
        },
        destPath: {
          type: "string",
          description:
            "Absolute local destination path (no .. segments) inside the safe download root (MUZZLE_DOWNLOAD_DIR, default <workspace>/muzzle-downloads); dotfiles and muzzle-internal files refused; symlinks refused, an existing file needs overwrite: true",
        },
        overwrite: {
          type: "boolean",
          description: "Optional (default false): replace an existing regular file at destPath",
        },
      },
      required: ["sessionId", "artifactId", "destPath"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO: unknown keys rejected; destPath must be absolute, ..-free, control-char-free, at most 4096 chars, free of dotfile components and muzzle-internal basenames (the root containment, live symlink/existing-file/executable checks are domain logic in the Api layer, not DTO shape).",
  }),

  browser_close: defineToolContract({
    inputSchema: sessionIdOnlyInputSchema(),
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO (SessionIdDto): unknown keys and malformed sessionId are rejected.",
  }),

  browser_profiles_list: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO with no fields: any key at all is rejected (the op takes {}).",
  }),

  browser_profile_delete: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        profile: {
          type: "string",
          description: `Name of the saved profile to delete (${BROWSER_PROFILE_NAME_MESSAGE})`,
        },
      },
      required: ["profile"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO over the shared BrowserProfileNameFieldsDto: unknown keys and malformed profile names are rejected.",
  }),

  wait_for_operation: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        operationId: {
          type: "string",
          description:
            "Operation id (op_<48 lowercase hex>) from the tool that created the async operation",
        },
        timeoutMs: {
          type: "integer",
          minimum: OPERATION_LIMITS.minWaitMs,
          maximum: OPERATION_LIMITS.maxWaitMs,
          description: `Overall wait budget in ms (default 25000); the tool polls in bounded slices and returns a structured waiting state — not an error — when the budget elapses`,
        },
      },
      required: ["operationId"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO: unknown keys and malformed operationId/timeoutMs are rejected before any round-trip. The still-waiting outcome is a structured result with a re-poll hint, not an error; the ready branch claims once (never retried) through the registered local continuation, and fails closed without claiming when no continuation is registered for the kind.",
  }),

  cancel_operation: defineToolContract({
    inputSchema: {
      type: "object",
      properties: {
        operationId: {
          type: "string",
          description:
            "Operation id (op_<48 lowercase hex>) of this exclave's own active operation",
        },
      },
      required: ["operationId"],
      additionalProperties: false,
    },
    unknownKeys: "reject",
    outOfRange: "reject",
    note: "Strict DTO: unknown keys and malformed operationId are rejected. Domain outcomes (unknown/foreign id, already terminal) return a structured answer; transport failures propagate.",
  }),
} as const satisfies Record<CatalogToolName, ToolSchemaContract>;
