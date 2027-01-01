/**
 * Golden snapshot of the current MCP tool schemas: the canonical JSON of
 * all 19 advertised inputSchemas as emitted by Dto.toJsonSchema(). Keys
 * are sorted recursively and `required` arrays are sorted (both are sets
 * semantically); catalog.test.ts compares the emitter output against this
 * fixture after the same canonicalization. The browser_act x/y coordinate
 * bounds (minimum 0, maximum 100000 — top-level and batch-item) are folded
 * in here: the emitter derives them from the DTO's @Min/@Max, which always
 * rejected out-of-range coordinates, so advertising them only makes the
 * schema more accurate.
 */
export const BASE_EMITTED_SCHEMAS: Record<string, unknown> = {
  browser_act: {
    additionalProperties: false,
    properties: {
      action: {
        description:
          "The action to perform (single-action mode; mutually exclusive with actions[]). Browser-chrome shortcuts are refused with act_native_shortcut, native picker controls with act_native_control",
        enum: ["click", "fill", "type", "press", "click_at", "drag"],
        type: "string",
      },
      actions: {
        description:
          "Batched mode (mutually exclusive with the single-action fields): 1-16 actions executed in order in one round-trip, stopping at the first error, dialog or popup; the result carries per-action statuses plus the final page state. Items follow the single-action companion rules (click needs ref; fill/type need ref+text; press needs ref+key; click_at needs x+y only; drag needs from+to and no top-level ref/text/key/x/y)",
        items: {
          additionalProperties: false,
          properties: {
            action: {
              enum: ["click", "fill", "type", "press", "click_at", "drag"],
              type: "string",
            },
            from: {
              additionalProperties: false,
              description: "Drag source endpoint (drag items only)",
              properties: {
                ref: {
                  description:
                    "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); exactly one of ref or x+y per endpoint",
                  type: "string",
                },
                x: {
                  description:
                    "Viewport pixel x (top-left origin); exactly one of ref or x+y per endpoint",
                  maximum: 100000,
                  minimum: 0,
                  type: "integer",
                },
                y: {
                  description:
                    "Viewport pixel y (top-left origin); exactly one of ref or x+y per endpoint",
                  maximum: 100000,
                  minimum: 0,
                  type: "integer",
                },
              },
              type: "object",
            },
            key: {
              type: "string",
            },
            ref: {
              type: "string",
            },
            steps: {
              maximum: 64,
              minimum: 1,
              type: "integer",
            },
            text: {
              type: "string",
            },
            to: {
              additionalProperties: false,
              description: "Drag destination endpoint (drag items only)",
              properties: {
                ref: {
                  description:
                    "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); exactly one of ref or x+y per endpoint",
                  type: "string",
                },
                x: {
                  description:
                    "Viewport pixel x (top-left origin); exactly one of ref or x+y per endpoint",
                  maximum: 100000,
                  minimum: 0,
                  type: "integer",
                },
                y: {
                  description:
                    "Viewport pixel y (top-left origin); exactly one of ref or x+y per endpoint",
                  maximum: 100000,
                  minimum: 0,
                  type: "integer",
                },
              },
              type: "object",
            },
            x: {
              maximum: 100000,
              minimum: 0,
              type: "integer",
            },
            y: {
              maximum: 100000,
              minimum: 0,
              type: "integer",
            },
          },
          required: ["action"],
          type: "object",
        },
        type: "array",
      },
      from: {
        additionalProperties: false,
        description:
          "Drag source endpoint (drag action only, 0.9.19): an object with exactly one of ref or x+y; forbidden for every other action",
        properties: {
          ref: {
            description:
              "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); exactly one of ref or x+y per endpoint",
            type: "string",
          },
          x: {
            description:
              "Viewport pixel x (top-left origin); exactly one of ref or x+y per endpoint",
            maximum: 100000,
            minimum: 0,
            type: "integer",
          },
          y: {
            description:
              "Viewport pixel y (top-left origin); exactly one of ref or x+y per endpoint",
            maximum: 100000,
            minimum: 0,
            type: "integer",
          },
        },
        type: "object",
      },
      includeScreenshot: {
        description:
          "Optional (default false): also attach a bounded inline JPEG (<= 96 KiB base64, password inputs masked) as an image content block after the final action — a one-round-trip visual check that suppresses the default compact snapshot unless includeSnapshot: true is passed explicitly. Never fails the action — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
        type: "boolean",
      },
      includeSnapshot: {
        description:
          'Optional (default true with snapshotMode "compact" when both includeSnapshot and includeScreenshot are omitted): the bounded post-action aria snapshot rides in the result so fresh refs arrive in the same round-trip — opt out with includeSnapshot: false (zero snapshot overhead, e.g. fire-and-forget actions). includeScreenshot: true suppresses the default snapshot unless includeSnapshot: true is passed explicitly; snapshotMode alone implies includeSnapshot. A capture problem never fails the action; the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed)',
        type: "boolean",
      },
      key: {
        description: "Key name for press (e.g. Enter, Tab)",
        type: "string",
      },
      ref: {
        description:
          "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); required for click/fill/type/press, not allowed for click_at or drag",
        type: "string",
      },
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
      snapshotMode: {
        description:
          'Optional mode for the included snapshot: "compact" (the default for both the default capture and an explicit includeSnapshot: true), "interactive", "full" or "diff" (0.9.21 opt-in: only the lines changed since the previous snapshot in this session, auto-falling back to "compact" when no baseline exists or the diff would not save bytes) — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). The inline snapshot is capped at ~128 KiB; "compact"/"interactive" fit large pages to that cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker when needed (refs and challenge iframes preserved). Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
        enum: ["full", "compact", "interactive", "diff"],
        type: "string",
      },
      steps: {
        description:
          "Optional drag trajectory hint (drag action only, 0.9.19), 1..64 (runtime default 8); forbidden for every other action",
        maximum: 64,
        minimum: 1,
        type: "integer",
      },
      text: {
        description: "Text for fill/type actions",
        type: "string",
      },
      to: {
        additionalProperties: false,
        description:
          "Drag destination endpoint (drag action only, 0.9.19): an object with exactly one of ref or x+y; forbidden for every other action",
        properties: {
          ref: {
            description:
              "Snapshot ref from browser_snapshot (e12, possibly frame-qualified like f1e2); exactly one of ref or x+y per endpoint",
            type: "string",
          },
          x: {
            description:
              "Viewport pixel x (top-left origin); exactly one of ref or x+y per endpoint",
            maximum: 100000,
            minimum: 0,
            type: "integer",
          },
          y: {
            description:
              "Viewport pixel y (top-left origin); exactly one of ref or x+y per endpoint",
            maximum: 100000,
            minimum: 0,
            type: "integer",
          },
        },
        type: "object",
      },
      x: {
        description: "Viewport pixel x for click_at (top-left origin); required for click_at only",
        maximum: 100000,
        minimum: 0,
        type: "integer",
      },
      y: {
        description: "Viewport pixel y for click_at (top-left origin); required for click_at only",
        maximum: 100000,
        minimum: 0,
        type: "integer",
      },
    },
    required: ["sessionId"],
    type: "object",
  },
  browser_close: {
    additionalProperties: false,
    properties: {
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
    },
    required: ["sessionId"],
    type: "object",
  },
  browser_download_save: {
    additionalProperties: false,
    properties: {
      artifactId: {
        description:
          "Download artifact id (32 lowercase hex) from browser_downloads or a navigate/act result",
        type: "string",
      },
      destPath: {
        description:
          "Absolute local destination path (no .. segments) inside the safe download root (MUZZLE_DOWNLOAD_DIR, default <workspace>/muzzle-downloads); dotfiles and muzzle-internal files refused; symlinks refused, an existing file needs overwrite: true",
        type: "string",
      },
      overwrite: {
        description: "Optional (default false): replace an existing regular file at destPath",
        type: "boolean",
      },
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
    },
    required: ["sessionId", "artifactId", "destPath"],
    type: "object",
  },
  browser_downloads: {
    additionalProperties: false,
    properties: {
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
    },
    required: ["sessionId"],
    type: "object",
  },
  browser_fill_secret: {
    additionalProperties: false,
    properties: {
      field: {
        description: "Which field to fill when ref is given (username or password)",
        enum: ["username", "password"],
        type: "string",
      },
      ref: {
        description: "Optional snapshot ref to target a specific input; requires field",
        type: "string",
      },
      secretKey: {
        description: "Key of the login secret to fill from (see list_secrets)",
        type: "string",
      },
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
    },
    required: ["sessionId", "secretKey"],
    type: "object",
  },
  browser_navigate: {
    additionalProperties: false,
    properties: {
      includeScreenshot: {
        description:
          "Optional (default false): also attach a bounded inline JPEG (<= 96 KiB base64, password inputs masked) as an image content block — a one-round-trip visual check that suppresses the default compact snapshot unless includeSnapshot: true is passed explicitly. Never fails the navigation — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
        type: "boolean",
      },
      includeSnapshot: {
        description:
          'Optional (default true with snapshotMode "compact" when both includeSnapshot and includeScreenshot are omitted): the post-navigation aria snapshot rides in the result so refs arrive in the same round-trip — opt out with includeSnapshot: false (zero snapshot overhead). includeScreenshot: true suppresses the default snapshot unless includeSnapshot: true is passed explicitly; snapshotMode alone implies includeSnapshot. If the capture fails, the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed) instead of failing the navigation',
        type: "boolean",
      },
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
      snapshotMode: {
        description:
          'Optional mode for the included snapshot: "compact" (the default for both the default capture and an explicit includeSnapshot: true), "interactive", "full" or "diff" (0.9.21 opt-in: only the lines changed since the previous snapshot in this session, auto-falling back to "compact" when no baseline exists or the diff would not save bytes) — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). The inline snapshot is capped at ~128 KiB (the standalone browser_snapshot gets the full ~256 KiB result budget); "compact"/"interactive" fit large pages to that cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker when needed (refs and challenge iframes preserved); "full" gives the complete tree or fails with snapshot_too_large. Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
        enum: ["full", "compact", "interactive", "diff"],
        type: "string",
      },
      url: {
        description: "https:// URL to navigate to",
        type: "string",
      },
      waitUntil: {
        description:
          'Optional wait condition: "load" (default) or "domcontentloaded" (faster on heavy pages — resolves when the HTML is parsed)',
        enum: ["load", "domcontentloaded"],
        type: "string",
      },
    },
    required: ["sessionId", "url"],
    type: "object",
  },
  browser_open: {
    additionalProperties: false,
    properties: {
      autoScreenshot: {
        description:
          'Optional (default "off"): "on_change" attaches a bounded inline JPEG (<= 96 KiB base64, password inputs masked) to navigate/act results — deduplicated by frame hash (screenshotUnchanged) and suppressed with screenshotOmitted "sensitive_page" while a filled password is armed',
        enum: ["off", "on_change"],
        type: "string",
      },
      profile: {
        description:
          "Optional persistent profile name (profile must be 1-64 chars of letters, numbers, dots, dashes or underscores, starting with a letter or number). Browsing data survives browser_close and is restored on the next open with the same name. Recommended: one profile per credential set or site identity.",
        type: "string",
      },
      recordVideo: {
        description:
          "Opt-in (default off): record the session as a .webm artifact; browser_close returns a metadata-only descriptor (bytes never fetchable by the agent over MCP). Discarded at close when a password was filled via browser_fill_secret",
        type: "boolean",
      },
    },
    type: "object",
  },
  browser_profile_delete: {
    additionalProperties: false,
    properties: {
      profile: {
        description:
          "Name of the saved profile to delete (profile must be 1-64 chars of letters, numbers, dots, dashes or underscores, starting with a letter or number)",
        type: "string",
      },
    },
    required: ["profile"],
    type: "object",
  },
  browser_profiles_list: {
    additionalProperties: false,
    properties: {},
    type: "object",
  },
  browser_reload: {
    additionalProperties: false,
    properties: {
      includeScreenshot: {
        description:
          "Optional (default false): also attach a bounded inline JPEG (<= 96 KiB base64, password inputs masked) as an image content block — a one-round-trip visual check that suppresses the default compact snapshot unless includeSnapshot: true is passed explicitly. Never fails the reload — screenshotOmitted carries a reason code (too_large / sensitive_page / screenshot_blocked_sensitive / screenshot_unmaskable / screenshot_timeout / screenshot_failed)",
        type: "boolean",
      },
      includeSnapshot: {
        description:
          'Optional (default true with snapshotMode "compact" when both includeSnapshot and includeScreenshot are omitted): the post-reload aria snapshot rides in the result so refs arrive in the same round-trip — opt out with includeSnapshot: false (zero snapshot overhead). includeScreenshot: true suppresses the default snapshot unless includeSnapshot: true is passed explicitly; snapshotMode alone implies includeSnapshot. If the capture fails, the result carries snapshotOmitted with a reason code (snapshot_too_large / snapshot_timeout / snapshot_blocked_sensitive / snapshot_unredactable / snapshot_not_settled / snapshot_capture_failed / snapshot_failed) instead of failing the reload',
        type: "boolean",
      },
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
      snapshotMode: {
        description:
          'Optional mode for the included snapshot: "compact" (the default for both the default capture and an explicit includeSnapshot: true), "interactive", "full" or "diff" (0.9.21 opt-in: only the lines changed since the previous snapshot in this session, auto-falling back to "compact" when no baseline exists or the diff would not save bytes) — same values as the standalone browser_snapshot mode parameter (maxDepth is standalone-only). The inline snapshot is capped at ~128 KiB (the standalone browser_snapshot gets the full ~256 KiB result budget); "compact"/"interactive" fit large pages to that cap, truncating the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker when needed (refs and challenge iframes preserved); "full" gives the complete tree or fails with snapshot_too_large. Implies includeSnapshot when omitted; rejects an explicit includeSnapshot: false',
        enum: ["full", "compact", "interactive", "diff"],
        type: "string",
      },
      waitUntil: {
        description:
          'Optional wait condition: "load" (default) or "domcontentloaded" (faster on heavy pages — resolves when the HTML is parsed)',
        enum: ["load", "domcontentloaded"],
        type: "string",
      },
    },
    required: ["sessionId"],
    type: "object",
  },
  browser_request_takeover: {
    additionalProperties: false,
    properties: {
      reason: {
        description:
          "Optional human-readable reason for the takeover request (trimmed, at most 240 chars, no control characters)",
        maxLength: 240,
        pattern: "^[^\\u0000-\\u001F\\u007F]*$",
        type: "string",
      },
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
    },
    required: ["sessionId"],
    type: "object",
  },
  browser_screenshot: {
    additionalProperties: false,
    properties: {
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
    },
    required: ["sessionId"],
    type: "object",
  },
  browser_snapshot: {
    additionalProperties: false,
    properties: {
      maxDepth: {
        description:
          "Optional depth cap (top-level nodes are depth 1); clipped children are replaced by a '- ... [truncated]' marker",
        maximum: 32,
        minimum: 1,
        type: "integer",
      },
      mode: {
        description:
          'Optional snapshot mode (default "compact" at this MCP tool layer; the Hub/Navigator wire default remains "full"). "compact" (prunes empty wrappers/chains, truncates long static text) and "interactive" (only actionable controls plus minimal named context; empty when the page has no interactive elements — fall back to "compact"/"full" for static content) FIT large pages to the budget: they tighten further and, when still over, truncate the tail with an explicit \'- ... [truncated: N lines omitted to fit budget; use browser_snapshot(mode="interactive") or maxDepth to narrow]\' marker, always preserving refs and ref-carrying challenge iframes. "full" is the verbatim opt-in and stays strict: on large pages it can exceed the size budget and fail with snapshot_too_large. "diff" (0.9.21, opt-in) returns only the lines changed since the previous snapshot in this session — unchanged runs collapse to \'- ... [N unchanged lines]\', removed lines are never shown (no stale refs), an unchanged page answers a short no-changes header, and it auto-falls back to "compact" on the first capture, after a navigation or URL change, or when the diff would not save bytes. Refs are preserved verbatim in every mode',
        enum: ["full", "compact", "interactive", "diff"],
        type: "string",
      },
      sessionId: {
        description: "Session id from browser_open",
        type: "string",
      },
    },
    required: ["sessionId"],
    type: "object",
  },
  cancel_operation: {
    additionalProperties: false,
    properties: {
      operationId: {
        description: "Operation id (op_<48 lowercase hex>) of this exclave's own active operation",
        type: "string",
      },
    },
    required: ["operationId"],
    type: "object",
  },
  get_plain_secret: {
    additionalProperties: false,
    properties: {
      field: {
        description:
          'Field of a typed secret (e.g. "username", "password" for a login; "number" for a card); required for login/card secrets, omit for text/note',
        type: "string",
      },
      key: {
        description: "Key of the secret to get",
        type: "string",
      },
    },
    required: ["key"],
    type: "object",
  },
  inject_secret: {
    additionalProperties: false,
    properties: {
      args: {
        description: "Arguments to pass to the command",
        items: {
          type: "string",
        },
        type: "array",
      },
      command: {
        description: "Executable or command name to run",
        type: "string",
      },
      cwd: {
        description: "Optional working directory",
        type: "string",
      },
      env: {
        additionalProperties: {
          type: "string",
        },
        description:
          'Map of environment variable name to secret field, e.g. {USER: "username", PASS: "password"}. All entries are revealed from the same secret in one atomic call; at most 16 entries.',
        type: "object",
      },
      key: {
        description: "Key of the secret to inject",
        type: "string",
      },
    },
    required: ["key", "env", "command"],
    type: "object",
  },
  list_secrets: {
    additionalProperties: false,
    properties: {
      limit: {
        description: "Page size (1..512); the server clamps out-of-range values",
        maximum: 512,
        minimum: 1,
        type: "integer",
      },
      offset: {
        description: "Rows to skip, sorted by key; the server clamps negatives to 0",
        minimum: 0,
        type: "integer",
      },
    },
    type: "object",
  },
  sudo_exec: {
    additionalProperties: false,
    properties: {
      args: {
        description: "Arguments passed to the command directly (no shell)",
        items: {
          type: "string",
        },
        type: "array",
      },
      command: {
        description: "Executable or command name to run (no shell, no path traversal)",
        type: "string",
      },
      cwd: {
        description: "Optional working directory",
        type: "string",
      },
      reason: {
        description: "Why this command must run; recorded in the audit log",
        type: "string",
      },
      timeoutMs: {
        description:
          "Execution budget in ms; values outside 1000..600000 are rejected, the grant is clamped to the host's budget",
        maximum: 600000,
        minimum: 1000,
        type: "integer",
      },
    },
    required: ["command", "reason"],
    type: "object",
  },
  wait_for_operation: {
    additionalProperties: false,
    properties: {
      operationId: {
        description:
          "Operation id (op_<48 lowercase hex>) from the tool that created the async operation",
        type: "string",
      },
      timeoutMs: {
        description:
          "Overall wait budget in ms (default 25000); the tool polls in bounded slices and returns a structured waiting state — not an error — when the budget elapses",
        maximum: 60000,
        minimum: 1000,
        type: "integer",
      },
    },
    required: ["operationId"],
    type: "object",
  },
};
