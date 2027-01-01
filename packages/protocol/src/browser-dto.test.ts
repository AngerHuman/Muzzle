/**
 * Contract tests for the shared browser DTOs (packages/protocol/src/browser-dto.ts)
 * — the single declaration the exclave client tools, the Hub's browser.* op
 * params and the navigator's control-API bodies all validate against.
 *
 * Scope (CR15-07 audit): this file pins only what is DTO-specific — the wire
 * vocabularies and their exact membership, the ref/profile/locale shapes, the
 * cross-field companion and mode rules, the coordinate/length/depth caps, the
 * strict (nested) descriptors, the snapshotMode/includeSnapshot contract and
 * the externally visible validation messages. Deleted as duplicates:
 * - generic @muzzle/validator mechanics (non-object input, strict unknown-key
 *   mechanism, subclass field inheritance) — covered in packages/validator and
 *   exercised through every consumer DTO subclass;
 * - white-box predicate tests (actCompanionsOk/actModeOk/dragEndpointOk/
 *   dragFieldOk/snapshotModeCompanionOk have no production consumers; the same
 *   rules are pinned here through the public validate() API);
 * - message substrings the consumer suites already pin end-to-end
 *   (clients/basic/src/tools/browser.test.ts matches on them via toThrow).
 */
import { describe, expect, test } from "bun:test";
import type { ValidatorClass } from "@muzzle/validator";
import {
  ACT_COMPANIONS_MESSAGE,
  ACT_MODE_MESSAGE,
  BROWSER_ACT_ACTIONS,
  BROWSER_ACT_ACTIONS_MESSAGE,
  BROWSER_AUTO_SCREENSHOT_MESSAGE,
  BROWSER_AUTO_SCREENSHOT_MODES,
  BROWSER_CHALLENGE_KINDS,
  BROWSER_FILL_STATUSES,
  BROWSER_INCLUDE_SCREENSHOT_MESSAGE,
  BROWSER_INCLUDE_SNAPSHOT_MESSAGE,
  BROWSER_NAVIGATE_URL_MESSAGE,
  BROWSER_PROFILE_NAME_MESSAGE,
  BROWSER_PROFILE_NAME_RE,
  BROWSER_PROFILE_STATUSES,
  BROWSER_REF_MESSAGE,
  BROWSER_REF_RE,
  BROWSER_SNAPSHOT_MAX_DEPTH_MESSAGE,
  BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE,
  BROWSER_SNAPSHOT_MODE_MESSAGE,
  BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE,
  BROWSER_SNAPSHOT_MODES,
  BROWSER_TAKEOVER_LIMITS,
  BROWSER_TAKEOVER_REASON_MAX_LENGTH,
  BROWSER_TAKEOVER_STATUSES,
  BROWSER_WAIT_UNTIL_MESSAGE,
  BROWSER_WAIT_UNTIL_VALUES,
  BrowserActFieldsDto,
  BrowserActInputDto,
  BrowserDragEndpointDto,
  BrowserNavigateFieldsDto,
  BrowserOpenProfileFieldsDto,
  BrowserProfileNameFieldsDto,
  BrowserReloadFieldsDto,
  BrowserRequestTakeoverFieldsDto,
  BrowserSnapshotFieldsDto,
  type BrowserSnapshotMode,
  CLICK_COORD_MESSAGE,
  DRAG_ENDPOINT_MESSAGE,
  DRAG_FROM_MESSAGE,
  DRAG_STEPS_COMPANION_MESSAGE,
  DRAG_STEPS_MESSAGE,
  DRAG_TO_MESSAGE,
  decodeLiveFrame,
  decodeLiveFrameHeader,
  EgressGeoJsonDto,
  encodeLiveFrame,
  isValidIanaTimezone,
  LIVE_FRAME_DEFAULT_QUALITY,
  LIVE_FRAME_HEADER_BYTES,
  LIVE_FRAME_LAST_SHA256_MESSAGE,
  LIVE_FRAME_QUALITY_MAX,
  LIVE_FRAME_QUALITY_MESSAGE,
  LIVE_FRAME_QUALITY_MIN,
  LiveFrameDto,
  LOCALE_BCP47_RE,
  MAX_BATCH_ACTIONS,
  MAX_CLICK_COORD,
  MAX_DRAG_STEPS,
  MAX_OPERATOR_COORD,
  MAX_OPERATOR_WHEEL_DELTA,
  MAX_SNAPSHOT_DEPTH,
  normalizeSnapshotCompanion,
  OPERATOR_COMPANIONS_MESSAGE,
  OPERATOR_INPUT_ACTIONS,
  OPERATOR_INPUT_ACTIONS_MESSAGE,
  OPERATOR_KEY_MAX_LENGTH,
  OPERATOR_KEY_MESSAGE,
  OPERATOR_MOUSE_BUTTON_MESSAGE,
  OPERATOR_TEXT_MAX_LENGTH,
  OperatorInputDto,
  TAKEOVER_STATE_ACTIVE_MESSAGE,
  TakeoverStateDto,
} from "./browser-dto";

/**
 * Validates `body` with the DTO class (never an unbound validate reference)
 * and expects rejection, pinning the first issue when `expected` is given.
 */
function expectInvalid<T>(
  Dto: ValidatorClass<T>,
  body: unknown,
  expected: { message?: string; code?: string; pathContains?: string } = {},
): void {
  const r = Dto.validate<T>(body);
  expect(r.ok).toBe(false);
  if (r.ok) return;
  if (expected.message !== undefined) expect(r.issues[0]?.message).toBe(expected.message);
  if (expected.code !== undefined) expect(r.issues[0]?.code).toBe(expected.code);
  if (expected.pathContains !== undefined) {
    expect(r.issues[0]?.path).toContain(expected.pathContains);
  }
}

/** Validates `body` with the DTO class and returns the parsed value. */
function expectValid<T>(Dto: ValidatorClass<T>, body: unknown): T {
  const r = Dto.validate<T>(body);
  expect(r.ok).toBe(true);
  if (!r.ok) throw new Error(`expected valid, got ${JSON.stringify(r.issues)}`);
  return r.value;
}

describe("wire vocabularies pin their exact membership (SSOT)", () => {
  test("the shared lists are exactly the documented values", () => {
    const lists: Array<[readonly string[], readonly string[]]> = [
      [BROWSER_ACT_ACTIONS, ["click", "fill", "type", "press", "click_at", "drag"]],
      [BROWSER_WAIT_UNTIL_VALUES, ["load", "domcontentloaded"]],
      [BROWSER_SNAPSHOT_MODES, ["full", "compact", "interactive", "diff"]],
      [BROWSER_AUTO_SCREENSHOT_MODES, ["off", "on_change"]],
      [BROWSER_PROFILE_STATUSES, ["created", "restored"]],
      [BROWSER_FILL_STATUSES, ["filled", "no_form", "challenge"]],
      [BROWSER_CHALLENGE_KINDS, ["cloudflare", "anubis", "generic"]],
    ];
    for (const [actual, expected] of lists) {
      expect([...actual], expected.join(",")).toEqual([...expected]);
    }
  });
});

describe("field shape predicates", () => {
  test("BROWSER_REF_RE accepts main-frame and frame-qualified refs only", () => {
    // fN-prefixed main-frame refs appear after navigations (round-3 E-3) and
    // must be accepted on the main frame too.
    for (const ref of ["e1", "e12", "f1e2", "f12e345", "f0e1", "f1e1", "f2e12", "f3e1"]) {
      expect(BROWSER_REF_RE.test(ref), ref).toBe(true);
    }
    for (const ref of ["e", "e0x", "ref12", "e-1", "E12", "f1e", "fe2", "f1xe2", "e2f1", ""]) {
      expect(BROWSER_REF_RE.test(ref), ref).toBe(false);
    }
  });

  test("BROWSER_PROFILE_NAME_RE accepts plain handles and rejects path/option shapes", () => {
    for (const name of ["work", "Work-1", "site.a", "a", "x".repeat(64), "9lives"]) {
      expect(BROWSER_PROFILE_NAME_RE.test(name), name).toBe(true);
    }
    for (const name of [
      "",
      ".hidden",
      "-flag",
      "_underline",
      "has space",
      "slash/inside",
      "..",
      "x".repeat(65),
      "ünicode",
    ]) {
      expect(BROWSER_PROFILE_NAME_RE.test(name), name).toBe(false);
    }
  });

  test("LOCALE_BCP47_RE accepts common BCP-47 tags and rejects malformed ones", () => {
    for (const good of [
      "en-US",
      "pl-PL",
      "zh-Hans-CN",
      "de-CH",
      "pt-BR",
      "nb-NO",
      "en",
      "fil-PH",
    ]) {
      expect(LOCALE_BCP47_RE.test(good), good).toBe(true);
    }
    for (const bad of [
      "",
      "EN-US",
      "en_US",
      "en-",
      "-US",
      "english-US",
      "en-USA-XYZTOOLONG",
      "../etc",
      "en US",
      "x".repeat(36),
    ]) {
      expect(LOCALE_BCP47_RE.test(bad), bad).toBe(false);
    }
  });

  test("isValidIanaTimezone accepts real IANA zones and rejects bogus ones", () => {
    for (const good of ["Europe/Warsaw", "America/New_York", "UTC", "Asia/Tokyo", "Etc/UTC"]) {
      expect(isValidIanaTimezone(good), good).toBe(true);
    }
    // A shape regex alone would accept these — the Intl check must not.
    for (const bad of [
      "Mars/Olympus",
      "Invalid/Zone",
      "../etc",
      "",
      "   ",
      "Europe/Warsaw/Extra",
      123,
      null,
      undefined,
    ]) {
      expect(isValidIanaTimezone(bad), String(bad)).toBe(false);
    }
  });
});

describe("browser_act fields (BrowserActFieldsDto / BrowserActInputDto)", () => {
  const refFrom = { ref: "e1" };
  const refTo = { ref: "f2e3" };
  const coordFrom = { x: 100, y: 200 };
  const coordTo = { x: 300, y: 400 };

  test("accepts every action with its required companions, in both DTOs", () => {
    const valid: Array<Record<string, unknown>> = [
      { action: "click", ref: "e1" },
      { action: "fill", ref: "e1", text: "a" },
      { action: "type", ref: "e1", text: "a" },
      { action: "press", ref: "e1", key: "Enter" },
      { action: "click_at", x: 350, y: 175 },
      { action: "click_at", x: 0, y: 0 },
      { action: "click_at", x: MAX_CLICK_COORD, y: MAX_CLICK_COORD },
    ];
    for (const body of valid) {
      expectValid(BrowserActFieldsDto, body);
      expectValid(BrowserActInputDto, body);
    }
    // Drag: all four endpoint combinations, single-action mode and batch.
    for (const [from, to] of [
      [refFrom, refTo],
      [refFrom, coordTo],
      [coordFrom, refTo],
      [coordFrom, coordTo],
    ]) {
      expectValid(BrowserActFieldsDto, { action: "drag", from, to });
      expectValid(BrowserActInputDto, { action: "drag", from, to });
    }
    expectValid(BrowserActInputDto, {
      actions: [
        { action: "click", ref: "e1" },
        { action: "drag", from: refFrom, to: coordTo, steps: 12 },
      ],
    });
  });

  test("rejects contract violations with the shared messages", () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ action: "evaluate", ref: "e1" }, BROWSER_ACT_ACTIONS_MESSAGE],
      // Missing or extra companions (the cross-field companion rule).
      [{ action: "click" }, ACT_COMPANIONS_MESSAGE],
      [{ action: "fill", ref: "e1" }, ACT_COMPANIONS_MESSAGE],
      [{ action: "type", ref: "e1" }, ACT_COMPANIONS_MESSAGE],
      [{ action: "press", ref: "e1" }, ACT_COMPANIONS_MESSAGE],
      [{ action: "click_at" }, ACT_COMPANIONS_MESSAGE],
      [{ action: "click_at", x: 1 }, ACT_COMPANIONS_MESSAGE],
      [{ action: "click_at", x: 1, y: 2, ref: "e1" }, ACT_COMPANIONS_MESSAGE],
      [{ action: "click", ref: "e1", x: 1, y: 2 }, ACT_COMPANIONS_MESSAGE],
      [{ action: "click", ref: "#btn" }, BROWSER_REF_MESSAGE],
      // Drag endpoints and companions.
      [{ action: "drag", to: refTo }, DRAG_FROM_MESSAGE],
      [{ action: "drag", from: refFrom }, DRAG_TO_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, ref: "e1" }, ACT_COMPANIONS_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, text: "a" }, ACT_COMPANIONS_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, key: "Enter" }, ACT_COMPANIONS_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, x: 1 }, ACT_COMPANIONS_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, y: 2 }, ACT_COMPANIONS_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, x: 1, y: 2 }, ACT_COMPANIONS_MESSAGE],
      // Drag fields on every non-drag action.
      [{ action: "click", ref: "e1", from: refFrom }, DRAG_FROM_MESSAGE],
      [{ action: "click", ref: "e1", to: refTo }, DRAG_TO_MESSAGE],
      [{ action: "click", ref: "e1", steps: 4 }, DRAG_STEPS_COMPANION_MESSAGE],
      [{ action: "fill", ref: "e1", text: "a", from: refFrom }, DRAG_FROM_MESSAGE],
      [{ action: "press", ref: "e1", key: "Enter", to: coordTo }, DRAG_TO_MESSAGE],
      [{ action: "click_at", x: 1, y: 2, steps: 4 }, DRAG_STEPS_COMPANION_MESSAGE],
      // Drag steps bounds.
      [{ action: "drag", from: refFrom, to: refTo, steps: 0 }, DRAG_STEPS_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, steps: MAX_DRAG_STEPS + 1 }, DRAG_STEPS_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, steps: 1.5 }, DRAG_STEPS_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, steps: "8" }, DRAG_STEPS_MESSAGE],
      [{ action: "drag", from: refFrom, to: refTo, steps: -3 }, DRAG_STEPS_MESSAGE],
      // Drag endpoint field shapes (strict nested descriptors).
      [{ action: "drag", from: { ref: "#btn" }, to: refTo }, BROWSER_REF_MESSAGE],
      [
        { action: "drag", from: coordFrom, to: { x: MAX_CLICK_COORD + 1, y: 1 } },
        CLICK_COORD_MESSAGE,
      ],
      [{ action: "drag", from: { x: 1.5, y: 2 }, to: refTo }, CLICK_COORD_MESSAGE],
    ];
    for (const [body, message] of cases) {
      expectInvalid(BrowserActFieldsDto, body, { message });
    }
    // The Input DTO reports an absent from first when both endpoints are missing.
    expectInvalid(BrowserActInputDto, { action: "drag" }, { message: DRAG_FROM_MESSAGE });
    // The action field itself is required (restored CR15-07 follow-up pin).
    expectInvalid(BrowserActFieldsDto, {});
    // Steps hints at the bounds are accepted.
    expectValid(BrowserActFieldsDto, { action: "drag", from: refFrom, to: refTo, steps: 1 });
    expectValid(BrowserActFieldsDto, {
      action: "drag",
      from: refFrom,
      to: refTo,
      steps: MAX_DRAG_STEPS,
    });
  });

  test("enforces the text/key length caps and the click_at coordinate caps", () => {
    expectValid(BrowserActFieldsDto, { action: "fill", ref: "e1", text: "a".repeat(4096) });
    expectInvalid(BrowserActFieldsDto, { action: "fill", ref: "e1", text: "a".repeat(4097) });
    expectValid(BrowserActFieldsDto, { action: "press", ref: "e1", key: "a".repeat(64) });
    expectInvalid(BrowserActFieldsDto, { action: "press", ref: "e1", key: "a".repeat(65) });
    // These pass the companion rule (x+y present, no ref/text/key) and then
    // fail the coordinate checks — pinning the field-order precedence.
    for (const body of [
      { action: "click_at", x: -1, y: 1 },
      { action: "click_at", x: 1.5, y: 1 },
      { action: "click_at", x: "1", y: 1 },
      { action: "click_at", x: MAX_CLICK_COORD + 1, y: 1 },
      { action: "click_at", x: Number.NaN, y: 0 },
    ]) {
      expectInvalid(BrowserActFieldsDto, body, { message: CLICK_COORD_MESSAGE });
    }
  });

  test("rejects unknown keys (strict), including nested drag endpoints", () => {
    expectInvalid(
      BrowserActFieldsDto,
      { action: "click", ref: "e1", extra: 1 },
      { code: "unknownKey" },
    );
    expectInvalid(
      BrowserActFieldsDto,
      { action: "drag", from: { ref: "e1", bogus: 1 }, to: refTo },
      { code: "unknownKey" },
    );
    // A non-object endpoint and a batch item carrying a nested actions array
    // are refused as well.
    expectInvalid(BrowserActFieldsDto, { action: "drag", from: "e1", to: refTo });
    expectInvalid(BrowserActFieldsDto, { action: "click", ref: "e1", actions: [] });
  });
});

describe("browser_act drag endpoints (BrowserDragEndpointDto)", () => {
  test("exactly one of ref or x+y per endpoint", () => {
    expectValid(BrowserDragEndpointDto, { ref: "e1" });
    expectValid(BrowserDragEndpointDto, { x: 1, y: 2 });
    for (const endpoint of [
      { ref: "e1", x: 1, y: 2 },
      { ref: "e1", x: 1 },
      { x: 1 },
      { y: 2 },
      {},
      { ref: "e1", y: 2 },
    ]) {
      expectInvalid(BrowserDragEndpointDto, endpoint, { message: DRAG_ENDPOINT_MESSAGE });
    }
  });
});

describe("browser-act single-or-batch input (BrowserActInputDto mode rule)", () => {
  test("exactly one of action / actions, with no single-action companions on a batch", () => {
    const modeCases: Array<Record<string, unknown>> = [
      {},
      { action: "click", ref: "e1", actions: [{ action: "click", ref: "e2" }] },
      { actions: [] },
      { actions: [{ action: "click", ref: "e1" }], ref: "e1" },
      { actions: [{ action: "click", ref: "e1" }], text: "a" },
      { actions: [{ action: "click", ref: "e1" }], key: "Enter" },
      { actions: [{ action: "click", ref: "e1" }], x: 1 },
      { actions: [{ action: "click", ref: "e1" }], y: 2 },
      { actions: [{ action: "click", ref: "e1" }], from: { ref: "e1" } },
      { actions: [{ action: "click", ref: "e1" }], to: { ref: "e2" } },
      { actions: [{ action: "click", ref: "e1" }], steps: 4 },
    ];
    for (const body of modeCases) {
      expectInvalid(BrowserActInputDto, body, { message: ACT_MODE_MESSAGE });
    }
  });

  test("a valid batch parses every item; item errors carry the item path", () => {
    const value = expectValid(BrowserActInputDto, {
      actions: [
        { action: "fill", ref: "e1", text: "alice" },
        { action: "press", ref: "e1", key: "Enter" },
        { action: "click_at", x: 10, y: 20 },
      ],
      includeSnapshot: true,
    });
    expect(value.action).toBeUndefined();
    expect(value.actions?.length).toBe(3);
    expect(value.actions?.[0]).toEqual({ action: "fill", ref: "e1", text: "alice" });
    expect(value.includeSnapshot).toBe(true);

    expectInvalid(
      BrowserActInputDto,
      { actions: [{ action: "click" }] },
      {
        message: ACT_COMPANIONS_MESSAGE,
        pathContains: "actions[0]",
      },
    );
    expectInvalid(
      BrowserActInputDto,
      { actions: [{ action: "evaluate", ref: "e1" }] },
      {
        message: BROWSER_ACT_ACTIONS_MESSAGE,
      },
    );
    expectInvalid(BrowserActInputDto, { actions: [{ action: "click", ref: "e1", bogus: 1 }] });
  });

  test("the batch size is capped at MAX_BATCH_ACTIONS and actions must be an array", () => {
    expect(MAX_BATCH_ACTIONS).toBe(16);
    const atCap = Array.from({ length: MAX_BATCH_ACTIONS }, () => ({ action: "click", ref: "e1" }));
    expectValid(BrowserActInputDto, { actions: atCap });
    const overCap = Array.from({ length: MAX_BATCH_ACTIONS + 1 }, () => ({
      action: "click",
      ref: "e1",
    }));
    expectInvalid(BrowserActInputDto, { actions: overCap });
    expectInvalid(BrowserActInputDto, { actions: "nope" });
    expectInvalid(BrowserActInputDto, { actions: { action: "click" } });
  });

  test("includeSnapshot/includeScreenshot are optional booleans in both modes", () => {
    expectValid(BrowserActInputDto, { action: "click", ref: "e1", includeSnapshot: true });
    expectValid(BrowserActInputDto, {
      actions: [{ action: "click", ref: "e1" }],
      includeSnapshot: false,
    });
    expectInvalid(
      BrowserActInputDto,
      { action: "click", ref: "e1", includeSnapshot: "yes" },
      {
        message: BROWSER_INCLUDE_SNAPSHOT_MESSAGE,
      },
    );
    expectValid(BrowserActInputDto, { action: "click", ref: "e1", includeScreenshot: true });
    expectValid(BrowserActInputDto, {
      actions: [{ action: "click", ref: "e1" }],
      includeScreenshot: true,
    });
    // includeScreenshot never disturbs the single-or-batch mode rule.
    expectInvalid(BrowserActInputDto, {
      action: "click",
      ref: "e1",
      actions: [{ action: "click", ref: "e1" }],
      includeScreenshot: true,
    });
    expectInvalid(
      BrowserActInputDto,
      { action: "click", ref: "e1", includeScreenshot: 1 },
      {
        message: BROWSER_INCLUDE_SCREENSHOT_MESSAGE,
      },
    );
  });
});

describe("browser_snapshot fields (BrowserSnapshotFieldsDto)", () => {
  test("accepts an empty body and every whitelisted mode", () => {
    const empty = expectValid(BrowserSnapshotFieldsDto, {});
    expect(empty.mode).toBeUndefined();
    expect(empty.maxDepth).toBeUndefined();
    for (const mode of BROWSER_SNAPSHOT_MODES) {
      expect(expectValid(BrowserSnapshotFieldsDto, { mode }).mode).toBe(mode);
    }
  });

  test("rejects non-whitelisted modes and out-of-bounds maxDepth with the shared messages", () => {
    expectInvalid(
      BrowserSnapshotFieldsDto,
      { mode: "minimal" },
      {
        message: BROWSER_SNAPSHOT_MODE_MESSAGE,
      },
    );
    expectInvalid(BrowserSnapshotFieldsDto, { mode: 1 });
    expectInvalid(BrowserSnapshotFieldsDto, { mode: null });
    expect(MAX_SNAPSHOT_DEPTH).toBe(32);
    expectValid(BrowserSnapshotFieldsDto, { maxDepth: 1 });
    expectValid(BrowserSnapshotFieldsDto, { maxDepth: MAX_SNAPSHOT_DEPTH });
    for (const maxDepth of [0, -1, MAX_SNAPSHOT_DEPTH + 1, 1.5, "3", null]) {
      expectInvalid(
        BrowserSnapshotFieldsDto,
        { maxDepth },
        {
          message: BROWSER_SNAPSHOT_MAX_DEPTH_MESSAGE,
        },
      );
    }
  });

  test("rejects unknown keys (strict)", () => {
    expectInvalid(BrowserSnapshotFieldsDto, { mode: "full", bogus: 1 });
    expectInvalid(BrowserSnapshotFieldsDto, { selector: ".foo" });
  });
});

describe("the snapshotMode/includeSnapshot companion rule on every surface", () => {
  const url = "https://example.com/";

  test("a mode is accepted with includeSnapshot true or omitted, on every surface", () => {
    // Standalone snapshot fields.
    expect(expectValid(BrowserSnapshotFieldsDto, { mode: "diff" }).mode).toBe("diff");
    // Navigate / reload / act inherit the whitelist through the shared DTOs.
    for (const snapshotMode of BROWSER_SNAPSHOT_MODES) {
      const nav = expectValid(BrowserNavigateFieldsDto, {
        url,
        includeSnapshot: true,
        snapshotMode,
      });
      expect(nav.snapshotMode).toBe(snapshotMode);
    }
    expectValid(BrowserReloadFieldsDto, { includeSnapshot: true, snapshotMode: "diff" });
    expectValid(BrowserActInputDto, {
      action: "click",
      ref: "e1",
      includeSnapshot: true,
      snapshotMode: "diff",
    });
    expectValid(BrowserActInputDto, {
      actions: [{ action: "click", ref: "e1" }],
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    // 0.9.7: a mode with includeSnapshot omitted is accepted on every surface.
    expect(
      expectValid(BrowserNavigateFieldsDto, { url, snapshotMode: "compact" }).snapshotMode,
    ).toBe("compact");
    expectValid(BrowserReloadFieldsDto, { snapshotMode: "compact" });
    expectValid(BrowserActInputDto, { action: "click", ref: "e1", snapshotMode: "full" });
    expectValid(BrowserActInputDto, {
      actions: [{ action: "click", ref: "e1" }],
      snapshotMode: "compact",
    });
  });

  test("an explicit includeSnapshot: false with a mode is rejected on every surface", () => {
    const rejected: Array<[ValidatorClass<unknown>, Record<string, unknown>]> = [
      [BrowserNavigateFieldsDto, { url, includeSnapshot: false, snapshotMode: "interactive" }],
      [BrowserReloadFieldsDto, { includeSnapshot: false, snapshotMode: "compact" }],
      [
        BrowserActInputDto,
        { action: "click", ref: "e1", includeSnapshot: false, snapshotMode: "full" },
      ],
      [
        BrowserActInputDto,
        {
          actions: [{ action: "click", ref: "e1" }],
          includeSnapshot: false,
          snapshotMode: "compact",
        },
      ],
      [
        BrowserActInputDto,
        { action: "click", ref: "e1", includeSnapshot: false, snapshotMode: "diff" },
      ],
    ];
    for (const [Dto, body] of rejected) {
      expectInvalid(Dto, body, { message: BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE });
    }
  });

  test("a non-whitelisted mode is rejected with the included-mode message", () => {
    expectInvalid(
      BrowserNavigateFieldsDto,
      { url, includeSnapshot: true, snapshotMode: "minimal" },
      { message: BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE },
    );
    expectInvalid(
      BrowserActInputDto,
      { action: "click", ref: "e1", includeSnapshot: true, snapshotMode: "minimal" },
      { message: BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE },
    );
    expectInvalid(
      BrowserReloadFieldsDto,
      { snapshotMode: "verbose" },
      {
        message: BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE,
      },
    );
  });

  test("omitted snapshotMode keeps the pre-0.9.2 shapes valid", () => {
    expectValid(BrowserNavigateFieldsDto, { url });
    expectValid(BrowserNavigateFieldsDto, { url, includeSnapshot: true });
    expectValid(BrowserNavigateFieldsDto, { url, waitUntil: "domcontentloaded" });
    expectValid(BrowserActInputDto, { action: "click", ref: "e1" });
    expectValid(BrowserActInputDto, { action: "click", ref: "e1", includeSnapshot: true });
    // maxDepth is not part of the navigate contract (unknown key, strict).
    expectInvalid(BrowserNavigateFieldsDto, { url, includeSnapshot: true, maxDepth: 3 });
  });

  test("normalizeSnapshotCompanion implies includeSnapshot from snapshotMode", () => {
    // Consumed by clients/basic/src/tools/browser.ts before the Hub call.
    type SnapFields = { includeSnapshot?: boolean; snapshotMode?: BrowserSnapshotMode };
    expect(normalizeSnapshotCompanion({ snapshotMode: "compact" } as SnapFields)).toEqual({
      snapshotMode: "compact",
      includeSnapshot: true,
    });
    expect(
      normalizeSnapshotCompanion({
        snapshotMode: "interactive",
        includeSnapshot: true,
      } as SnapFields),
    ).toEqual({ snapshotMode: "interactive", includeSnapshot: true });
    expect(normalizeSnapshotCompanion({} as SnapFields)).toEqual({});
    expect(normalizeSnapshotCompanion({ includeSnapshot: false } as SnapFields)).toEqual({
      includeSnapshot: false,
    });
    // An explicit false is never normalized (the companion rule rejects it first).
    expect(
      normalizeSnapshotCompanion({ snapshotMode: "full", includeSnapshot: false } as SnapFields),
    ).toEqual({ snapshotMode: "full", includeSnapshot: false });
  });
});

describe("browser_navigate fields (BrowserNavigateFieldsDto)", () => {
  const url = "https://example.com/";

  test("accepts the url alone and the whitelisted waitUntil values", () => {
    const alone = expectValid(BrowserNavigateFieldsDto, { url });
    expect(alone.waitUntil).toBeUndefined();
    expect(alone.includeSnapshot).toBeUndefined();
    expectValid(BrowserNavigateFieldsDto, { url, waitUntil: "load" });
    expectValid(BrowserNavigateFieldsDto, {
      url,
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
    });
  });

  test("rejects bad waitUntil/includeSnapshot/url shapes with the shared messages", () => {
    for (const waitUntil of ["networkidle", "commit", "Load", ""]) {
      expectInvalid(
        BrowserNavigateFieldsDto,
        { url, waitUntil },
        {
          message: BROWSER_WAIT_UNTIL_MESSAGE,
        },
      );
    }
    expectInvalid(
      BrowserNavigateFieldsDto,
      { url, includeSnapshot: "yes" },
      {
        message: BROWSER_INCLUDE_SNAPSHOT_MESSAGE,
      },
    );
    expectInvalid(
      BrowserNavigateFieldsDto,
      { url: "http://example.com/" },
      {
        message: BROWSER_NAVIGATE_URL_MESSAGE,
      },
    );
    expectInvalid(BrowserNavigateFieldsDto, { url, bogus: 1 });
  });

  test("includeScreenshot is an optional boolean", () => {
    const absent = expectValid(BrowserNavigateFieldsDto, { url });
    expect(absent.includeScreenshot).toBeUndefined();
    expectValid(BrowserNavigateFieldsDto, { url, includeScreenshot: true });
    expectValid(BrowserNavigateFieldsDto, { url, includeSnapshot: true, includeScreenshot: true });
    expectInvalid(
      BrowserNavigateFieldsDto,
      { url, includeScreenshot: "yes" },
      {
        message: BROWSER_INCLUDE_SCREENSHOT_MESSAGE,
      },
    );
  });
});

describe("browser_reload fields (BrowserReloadFieldsDto)", () => {
  test("accepts an empty options object and the whitelisted waitUntil values", () => {
    expectValid(BrowserReloadFieldsDto, {});
    for (const waitUntil of BROWSER_WAIT_UNTIL_VALUES) {
      expectValid(BrowserReloadFieldsDto, { waitUntil });
    }
    expectValid(BrowserReloadFieldsDto, { includeSnapshot: true, includeScreenshot: false });
  });

  test("rejects bad shapes with the shared messages and unknown keys (strict)", () => {
    expectInvalid(
      BrowserReloadFieldsDto,
      { waitUntil: "networkidle" },
      {
        message: BROWSER_WAIT_UNTIL_MESSAGE,
      },
    );
    expectInvalid(
      BrowserReloadFieldsDto,
      { includeSnapshot: "yes" },
      {
        message: BROWSER_INCLUDE_SNAPSHOT_MESSAGE,
      },
    );
    // Reload takes no target URL.
    expectInvalid(BrowserReloadFieldsDto, { url: "https://example.com/" }, { code: "unknownKey" });
    expectInvalid(BrowserReloadFieldsDto, { timeoutMs: 5000 }, { code: "unknownKey" });
  });
});

describe("browser open/profile fields", () => {
  test("BrowserOpenProfileFieldsDto: absent profile is fine, a bad one fails with the shared message", () => {
    expectValid(BrowserOpenProfileFieldsDto, {});
    expectValid(BrowserOpenProfileFieldsDto, { profile: "work" });
    expectInvalid(
      BrowserOpenProfileFieldsDto,
      { profile: "../etc" },
      {
        message: BROWSER_PROFILE_NAME_MESSAGE,
      },
    );
    expectInvalid(BrowserOpenProfileFieldsDto, { profile: 42 });
    expectInvalid(
      BrowserOpenProfileFieldsDto,
      { profile: "work", extra: 1 },
      { code: "unknownKey" },
    );
  });

  test("BrowserProfileNameFieldsDto: profile is required", () => {
    expectInvalid(BrowserProfileNameFieldsDto, {});
    expectValid(BrowserProfileNameFieldsDto, { profile: "work" });
    expectInvalid(
      BrowserProfileNameFieldsDto,
      { profile: "" },
      {
        message: BROWSER_PROFILE_NAME_MESSAGE,
      },
    );
  });

  test("autoScreenshot is an optional off/on_change vocabulary", () => {
    const absent = expectValid(BrowserOpenProfileFieldsDto, {});
    expect(absent.autoScreenshot).toBeUndefined();
    expectValid(BrowserOpenProfileFieldsDto, { autoScreenshot: "off" });
    expectValid(BrowserOpenProfileFieldsDto, { autoScreenshot: "on_change" });
    for (const autoScreenshot of ["onchange", "always", "ON_CHANGE", ""]) {
      expectInvalid(
        BrowserOpenProfileFieldsDto,
        { autoScreenshot },
        {
          message: BROWSER_AUTO_SCREENSHOT_MESSAGE,
        },
      );
    }
    expectInvalid(
      BrowserOpenProfileFieldsDto,
      { autoScreenshot: true },
      {
        message: BROWSER_AUTO_SCREENSHOT_MESSAGE,
      },
    );
    expectInvalid(BrowserOpenProfileFieldsDto, { autoScreenshot: "off", bogus: 1 });
  });
});

describe("EgressGeoJsonDto (untrusted third-party geo answers)", () => {
  test("accepts well-formed answers and strips extra keys", () => {
    const value = expectValid(EgressGeoJsonDto, {
      ip: "203.0.113.7",
      timezone: "Europe/Warsaw",
      country_code: "PL",
      city: "Gdansk",
      latitude: 54.35,
    });
    expect(value.ip).toBe("203.0.113.7");
    expect(value.timezone).toBe("Europe/Warsaw");
    expect(value.country_code).toBe("PL");
    expect("city" in value).toBe(false);
    // IPv6 answers (dual-stack egress) and IPv4-mapped literals are valid too.
    expectValid(EgressGeoJsonDto, {
      ip: "2a02:a312:c280:4c00:a21e:bff:fe15:c70c",
      timezone: "Europe/Warsaw",
      country_code: "PL",
    });
    expectValid(EgressGeoJsonDto, {
      ip: "::ffff:203.0.113.7",
      timezone: "UTC",
      country_code: "US",
    });
  });

  test("rejects malformed geo answers", () => {
    const base = { ip: "203.0.113.7", timezone: "Europe/Warsaw", country_code: "PL" };
    for (const bad of [
      { ...base, ip: "not-an-ip" },
      { ...base, ip: 123 },
      { ...base, timezone: "Mars/Olympus" },
      { ...base, timezone: "../etc" },
      { ...base, timezone: "x".repeat(65) },
      { ...base, country_code: "POL" },
      { ...base, country_code: "P1" },
      { ...base, country_code: 42 },
      { timezone: "Europe/Warsaw", country_code: "PL" },
      { ip: "203.0.113.7", country_code: "PL" },
      { ip: "203.0.113.7", timezone: "Europe/Warsaw" },
    ]) {
      expectInvalid(EgressGeoJsonDto, bad);
    }
  });
});

// --- HITP Phase 1 PR 1: takeover/operator-input/live-frame DTOs + frame codec ---

describe("HITP Phase 1 — takeover vocabulary and limits", () => {
  test("the status list and limits pin their exact values", () => {
    expect(BROWSER_TAKEOVER_STATUSES).toEqual(["none", "requested", "active"]);
    expect(BROWSER_TAKEOVER_LIMITS).toEqual({
      requestTtlMs: 300_000,
      activeIdleMs: 300_000,
      activeMaxMs: 900_000,
      disconnectGraceMs: 30_000,
    });
  });
});

describe("BrowserRequestTakeoverFieldsDto", () => {
  test("accepts an absent reason and trims a present one", () => {
    expect(expectValid(BrowserRequestTakeoverFieldsDto, {})).toEqual({});
    expect(expectValid(BrowserRequestTakeoverFieldsDto, { reason: "  need help  " })).toEqual({
      reason: "need help",
    });
    expect(
      expectValid(BrowserRequestTakeoverFieldsDto, {
        reason: "x".repeat(BROWSER_TAKEOVER_REASON_MAX_LENGTH),
      }),
    ).toEqual({ reason: "x".repeat(BROWSER_TAKEOVER_REASON_MAX_LENGTH) });
  });

  test("a whitespace-only reason counts as absent (trim + blank-as-absent)", () => {
    expect(expectValid(BrowserRequestTakeoverFieldsDto, { reason: "   " })).toEqual({});
  });

  test("rejects an over-long, control-carrying or non-string reason", () => {
    expectInvalid(BrowserRequestTakeoverFieldsDto, {
      reason: "x".repeat(BROWSER_TAKEOVER_REASON_MAX_LENGTH + 1),
    });
    expectInvalid(BrowserRequestTakeoverFieldsDto, { reason: "bad\u0007char" });
    expectInvalid(BrowserRequestTakeoverFieldsDto, { reason: "bad\u007fchar" });
    expectInvalid(BrowserRequestTakeoverFieldsDto, { reason: "line\nbreak" });
    expectInvalid(BrowserRequestTakeoverFieldsDto, { reason: 42 });
    expectInvalid(BrowserRequestTakeoverFieldsDto, { reason: null });
  });

  test("rejects unknown keys (strict options)", () => {
    expectInvalid(BrowserRequestTakeoverFieldsDto, { reason: "x", sessionId: "s" });
  });
});

describe("OperatorInputDto", () => {
  test("accepts every whitelisted action with its companion fields", () => {
    // mouse_move takes x+y only — a move carries no button.
    expectValid(OperatorInputDto, { action: "mouse_move", x: 10, y: 20 });
    for (const action of ["mouse_down", "mouse_up", "click", "dblclick"] as const) {
      expectValid(OperatorInputDto, { action, x: 10, y: 20 });
      expectValid(OperatorInputDto, { action, x: 10, y: 20, button: "middle" });
    }
    expectValid(OperatorInputDto, { action: "wheel", x: 10, y: 20, deltaX: 1.5, deltaY: -100 });
    for (const action of ["key_down", "key_up", "key_press"] as const) {
      expectValid(OperatorInputDto, { action, key: "w" });
      expectValid(OperatorInputDto, { action, key: "Control" });
    }
    expectValid(OperatorInputDto, { action: "insert_text", text: "hello world" });
  });

  test("accepts fractional CSS-pixel coordinates and the range edges", () => {
    expectValid(OperatorInputDto, { action: "mouse_move", x: 0, y: 0 });
    expectValid(OperatorInputDto, { action: "mouse_move", x: 1.5, y: 99.75 });
    expectValid(OperatorInputDto, {
      action: "mouse_move",
      x: MAX_OPERATOR_COORD,
      y: MAX_OPERATOR_COORD,
    });
    expectValid(OperatorInputDto, {
      action: "wheel",
      x: 1,
      y: 1,
      deltaX: MAX_OPERATOR_WHEEL_DELTA,
      deltaY: -MAX_OPERATOR_WHEEL_DELTA,
    });
  });

  test("rejects out-of-range or non-finite coordinates and wheel deltas", () => {
    for (const bad of [
      { action: "mouse_move", x: -1, y: 0 },
      { action: "mouse_move", x: 0, y: MAX_OPERATOR_COORD + 1 },
      { action: "mouse_move", x: Number.NaN, y: 0 },
      { action: "mouse_move", x: Number.POSITIVE_INFINITY, y: 0 },
      { action: "mouse_move", x: "10", y: 0 },
      { action: "wheel", x: 0, y: 0, deltaX: MAX_OPERATOR_WHEEL_DELTA + 1, deltaY: 0 },
      { action: "wheel", x: 0, y: 0, deltaX: 0, deltaY: -MAX_OPERATOR_WHEEL_DELTA - 1 },
      { action: "wheel", x: 0, y: 0, deltaX: Number.NaN, deltaY: 0 },
    ]) {
      expectInvalid(OperatorInputDto, bad);
    }
  });

  test("enforces the companion rule per action", () => {
    // Mouse actions need x+y; wheel needs x+y+deltaX+deltaY; keys need key; text needs text.
    expectInvalid(OperatorInputDto, { action: "click", x: 10 });
    expectInvalid(OperatorInputDto, { action: "click", y: 20 });
    expectInvalid(OperatorInputDto, { action: "mouse_down", button: "left" });
    // mouse_move forbids button (the dispatch ignores it); the button actions allow it.
    expectInvalid(OperatorInputDto, { action: "mouse_move", x: 1, y: 2, button: "left" });
    expectInvalid(OperatorInputDto, { action: "wheel", x: 1, y: 2, deltaX: 3 });
    expectInvalid(OperatorInputDto, { action: "wheel", x: 1, y: 2 });
    expectInvalid(OperatorInputDto, { action: "key_down" });
    expectInvalid(OperatorInputDto, { action: "key_press", key: "w", x: 1, y: 2 });
    expectInvalid(OperatorInputDto, { action: "insert_text" });
    expectInvalid(OperatorInputDto, { action: "insert_text", text: "hi", key: "w" });
    // Forbidden companions on the wrong action.
    expectInvalid(OperatorInputDto, { action: "click", x: 1, y: 2, deltaX: 3, deltaY: 4 });
    expectInvalid(OperatorInputDto, { action: "click", x: 1, y: 2, key: "w" });
    expectInvalid(OperatorInputDto, { action: "click", x: 1, y: 2, text: "hi" });
    expectInvalid(OperatorInputDto, {
      action: "wheel",
      x: 1,
      y: 2,
      deltaX: 3,
      deltaY: 4,
      button: "left",
    });
    expectInvalid(OperatorInputDto, { action: "key_down", key: "w", button: "left" });
    expectInvalid(OperatorInputDto, { action: "key_down", key: "w", deltaX: 1, deltaY: 1 });
    expectInvalid(OperatorInputDto, { action: "insert_text", text: "hi", x: 1, y: 2 });
    // The failure carries the readable companion message.
    const r = OperatorInputDto.validate({ action: "click", x: 1 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(OPERATOR_COMPANIONS_MESSAGE);
  });

  test("rejects an unknown action with the actions message", () => {
    const r = OperatorInputDto.validate({ action: "hover", x: 1, y: 2 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(OPERATOR_INPUT_ACTIONS_MESSAGE);
    expectInvalid(OperatorInputDto, { x: 1, y: 2 });
  });

  test("enforces the button whitelist", () => {
    expectInvalid(OperatorInputDto, { action: "click", x: 1, y: 2, button: "right-ish" });
    expectInvalid(OperatorInputDto, { action: "click", x: 1, y: 2, button: 1 });
    const r = OperatorInputDto.validate({ action: "click", x: 1, y: 2, button: "aux" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(OPERATOR_MOUSE_BUTTON_MESSAGE);
  });

  test("enforces the key/text length bounds and the NUL ban", () => {
    expectValid(OperatorInputDto, { action: "key_down", key: "k".repeat(OPERATOR_KEY_MAX_LENGTH) });
    expectInvalid(OperatorInputDto, {
      action: "key_down",
      key: "k".repeat(OPERATOR_KEY_MAX_LENGTH + 1),
    });
    expectInvalid(OperatorInputDto, { action: "key_down", key: "" });
    expectInvalid(OperatorInputDto, { action: "key_down", key: "a\u0000b" });
    expectInvalid(OperatorInputDto, { action: "key_down", key: 42 });
    expectValid(OperatorInputDto, {
      action: "insert_text",
      text: "t".repeat(OPERATOR_TEXT_MAX_LENGTH),
    });
    expectInvalid(OperatorInputDto, {
      action: "insert_text",
      text: "t".repeat(OPERATOR_TEXT_MAX_LENGTH + 1),
    });
    expectInvalid(OperatorInputDto, { action: "insert_text", text: "" });
    expectInvalid(OperatorInputDto, { action: "insert_text", text: "a\u0000b" });
    const r = OperatorInputDto.validate({ action: "key_down", key: "a\u0000b" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(OPERATOR_KEY_MESSAGE);
  });

  test("rejects unknown keys (strict options)", () => {
    expectInvalid(OperatorInputDto, { action: "click", x: 1, y: 2, steps: 4 });
    expectInvalid(OperatorInputDto, { action: "key_down", key: "w", leaseId: "lse_x" });
  });

  test("the emitted JSON schema carries the Matches/MaxLength hints", () => {
    const schema = OperatorInputDto.toJsonSchema();
    expect(schema.additionalProperties).toBe(false);
    const props = schema.properties as Record<string, Record<string, unknown> | undefined>;
    expect(props.key?.minLength).toBe(1);
    expect(props.key?.maxLength).toBe(OPERATOR_KEY_MAX_LENGTH);
    expect(props.key?.pattern).toBe("^[^\\u0000]+$");
    expect(props.text?.maxLength).toBe(OPERATOR_TEXT_MAX_LENGTH);
    expect(props.action?.enum).toEqual([...OPERATOR_INPUT_ACTIONS]);
  });
});

describe("LiveFrameDto", () => {
  test("accepts an empty body (all fields optional)", () => {
    expect(expectValid(LiveFrameDto, {})).toEqual({});
  });

  test("enforces the quality bounds (int 20..85)", () => {
    expectValid(LiveFrameDto, { quality: LIVE_FRAME_QUALITY_MIN });
    expectValid(LiveFrameDto, { quality: LIVE_FRAME_QUALITY_MAX });
    expectValid(LiveFrameDto, { quality: LIVE_FRAME_DEFAULT_QUALITY });
    for (const bad of [
      { quality: LIVE_FRAME_QUALITY_MIN - 1 },
      { quality: LIVE_FRAME_QUALITY_MAX + 1 },
      { quality: 65.5 },
      { quality: "65" },
      { quality: Number.NaN },
    ]) {
      expectInvalid(LiveFrameDto, bad);
    }
    const r = LiveFrameDto.validate({ quality: 19 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(LIVE_FRAME_QUALITY_MESSAGE);
  });

  test("enforces the lastSha256 shape (64 lowercase hex)", () => {
    expectValid(LiveFrameDto, { lastSha256: "a".repeat(64) });
    expectValid(LiveFrameDto, { lastSha256: "0123456789abcdef".repeat(4) });
    for (const bad of [
      { lastSha256: "A".repeat(64) },
      { lastSha256: "a".repeat(63) },
      { lastSha256: "a".repeat(65) },
      { lastSha256: "g".repeat(64) },
      { lastSha256: 42 },
    ]) {
      expectInvalid(LiveFrameDto, bad);
    }
    const r = LiveFrameDto.validate({ lastSha256: "A".repeat(64) });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(LIVE_FRAME_LAST_SHA256_MESSAGE);
  });

  test("rejects unknown keys (strict options)", () => {
    expectInvalid(LiveFrameDto, { quality: 65, scale: "css" });
  });
});

describe("TakeoverStateDto", () => {
  test("requires a boolean active flag", () => {
    expect(expectValid(TakeoverStateDto, { active: true })).toEqual({ active: true });
    expect(expectValid(TakeoverStateDto, { active: false })).toEqual({ active: false });
    for (const bad of [{}, { active: "yes" }, { active: 1 }, { active: null }]) {
      expectInvalid(TakeoverStateDto, bad);
    }
    const r = TakeoverStateDto.validate({ active: "yes" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(TAKEOVER_STATE_ACTIVE_MESSAGE);
  });

  test("rejects unknown keys (strict options)", () => {
    expectInvalid(TakeoverStateDto, { active: true, leaseId: "lse_x" });
  });
});

describe("binary live-frame codec", () => {
  const JPEG = new Uint8Array([
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9,
  ]);

  test("round-trips a full frame (header + JPEG)", () => {
    const frame = encodeLiveFrame({ seq: 7, width: 1280, height: 720 }, JPEG);
    expect(frame.length).toBe(LIVE_FRAME_HEADER_BYTES + JPEG.length);
    const decoded = decodeLiveFrame(frame);
    expect(decoded.header).toEqual({ seq: 7, width: 1280, height: 720 });
    expect([...decoded.jpeg]).toEqual([...JPEG]);
  });

  test("writes the fixed 12-byte big-endian header (endianness pin)", () => {
    const frame = encodeLiveFrame({ seq: 0x01020304, width: 0x0506, height: 0x0708 }, JPEG);
    expect([...frame.slice(0, LIVE_FRAME_HEADER_BYTES)]).toEqual([
      0x01,
      0x02,
      0x03,
      0x04, // seq uint32 BE
      0x05,
      0x06, // width uint16 BE
      0x07,
      0x08, // height uint16 BE
      0x00,
      0x00,
      0x00,
      0x00, // reserved uint32 BE = 0
    ]);
    expect([...frame.slice(LIVE_FRAME_HEADER_BYTES)]).toEqual([...JPEG]);
  });

  test("decodes a header-only view (subarray with a byte offset)", () => {
    const frame = encodeLiveFrame({ seq: 42, width: 800, height: 600 }, JPEG);
    // A WS message buffer commonly carries the frame at a non-zero offset.
    const padded = new Uint8Array(frame.length + 8);
    padded.set(frame, 8);
    const view = padded.subarray(8);
    expect(decodeLiveFrameHeader(view.subarray(0, LIVE_FRAME_HEADER_BYTES))).toEqual({
      seq: 42,
      width: 800,
      height: 600,
    });
    expect(decodeLiveFrame(view).header).toEqual({ seq: 42, width: 800, height: 600 });
  });

  test("accepts an empty JPEG payload (header-only frame)", () => {
    const frame = encodeLiveFrame({ seq: 1, width: 1, height: 1 }, new Uint8Array(0));
    expect(frame.length).toBe(LIVE_FRAME_HEADER_BYTES);
    const decoded = decodeLiveFrame(frame);
    expect(decoded.header).toEqual({ seq: 1, width: 1, height: 1 });
    expect(decoded.jpeg.length).toBe(0);
  });

  test("rejects truncated buffers", () => {
    for (const length of [0, 1, 11]) {
      expect(() => decodeLiveFrameHeader(new Uint8Array(length))).toThrow(
        `malformed live frame: expected at least ${LIVE_FRAME_HEADER_BYTES} header bytes, got ${length}`,
      );
    }
    expect(() => decodeLiveFrame(new Uint8Array(5))).toThrow(/malformed live frame/);
  });

  test("rejects a non-zero reserved field", () => {
    const frame = encodeLiveFrame({ seq: 1, width: 2, height: 3 }, JPEG);
    const corrupted = new Uint8Array(frame);
    new DataView(corrupted.buffer).setUint32(8, 1);
    expect(() => decodeLiveFrameHeader(corrupted)).toThrow(
      "malformed live frame: reserved header field must be 0, got 1",
    );
  });

  test("rejects zero width/height on decode", () => {
    const frame = encodeLiveFrame({ seq: 1, width: 2, height: 3 }, JPEG);
    const corrupted = new Uint8Array(frame);
    new DataView(corrupted.buffer).setUint16(4, 0);
    expect(() => decodeLiveFrameHeader(corrupted)).toThrow(/width must be an integer between 1/);
  });

  test("encode validates the header ranges", () => {
    for (const bad of [
      { seq: -1, width: 1, height: 1 },
      { seq: 0x1_0000_0000, width: 1, height: 1 },
      { seq: 1.5, width: 1, height: 1 },
      { seq: 1, width: 0, height: 1 },
      { seq: 1, width: 1, height: 0 },
      { seq: 1, width: 0x1_0000, height: 1 },
      { seq: 1, width: 1, height: 0x1_0000 },
      { seq: 1, width: 2.5, height: 1 },
    ]) {
      expect(() => encodeLiveFrame(bad, JPEG)).toThrow(RangeError);
    }
    // The range edges are accepted.
    expect(encodeLiveFrame({ seq: 0xffffffff, width: 0xffff, height: 0xffff }, JPEG).length).toBe(
      LIVE_FRAME_HEADER_BYTES + JPEG.length,
    );
  });
});
