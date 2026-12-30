/**
 * Unit tests for the shared browser_act contract
 * (packages/protocol/src/browser-dto.ts) — the single declaration the
 * exclave client tool, the Hub's browser.act op params and the navigator's
 * control-API act body all validate against. These tests pin the contract
 * itself: action whitelist, ref shape, coordinate caps, field constraints
 * and the cross-field companion rule.
 */
import { describe, expect, test } from "bun:test";
import { IsBoolean, IsOptional } from "@muzzle/validator";
import {
  ACT_COMPANIONS_MESSAGE,
  ACT_MODE_MESSAGE,
  actCompanionsOk,
  actModeOk,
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
  BROWSER_WAIT_UNTIL_MESSAGE,
  BROWSER_WAIT_UNTIL_VALUES,
  BrowserActFieldsDto,
  BrowserActInputDto,
  BrowserDragEndpointDto,
  BrowserNavigateFieldsDto,
  BrowserOpenProfileFieldsDto,
  BrowserProfileNameFieldsDto,
  BrowserReloadFieldsDto,
  BrowserSnapshotFieldsDto,
  type BrowserSnapshotMode,
  CLICK_COORD_MESSAGE,
  DRAG_ENDPOINT_MESSAGE,
  DRAG_FROM_MESSAGE,
  DRAG_STEPS_COMPANION_MESSAGE,
  DRAG_STEPS_MESSAGE,
  DRAG_TO_MESSAGE,
  dragEndpointOk,
  dragFieldOk,
  EgressGeoJsonDto,
  isValidIanaTimezone,
  LOCALE_BCP47_RE,
  MAX_BATCH_ACTIONS,
  MAX_CLICK_COORD,
  MAX_DRAG_STEPS,
  MAX_SNAPSHOT_DEPTH,
  normalizeSnapshotCompanion,
  snapshotModeCompanionOk,
} from "./browser-dto";

describe("browser-act contract constants", () => {
  test("the action whitelist is exactly the six whitelisted actions", () => {
    expect([...BROWSER_ACT_ACTIONS]).toEqual([
      "click",
      "fill",
      "type",
      "press",
      "click_at",
      "drag",
    ]);
  });

  test("the ref shape accepts main-frame and frame-qualified refs only", () => {
    for (const ref of ["e1", "e12", "f1e2", "f12e345", "f0e1"]) {
      expect(BROWSER_REF_RE.test(ref)).toBe(true);
    }
    for (const ref of ["e", "e0x", "ref12", "e-1", "E12", "f1e", "fe2", "f1xe2", "e2f1", ""]) {
      expect(BROWSER_REF_RE.test(ref)).toBe(false);
    }
  });

  test("round-3 E-3: main-frame refs that gained an fN prefix after navigations are accepted", () => {
    // Live observation (0.7.15): after navigations/reloads the main frame's
    // refs come back as f1eN/f2eN/... while actions resolve them fine. The
    // contract (regex + docs + tool descriptions) must accept the f?eN shape
    // on the main frame too — consumers must not parse ^e\d+$ only.
    for (const ref of ["f1e1", "f2e12", "f3e1", "f12e345"]) {
      expect(BROWSER_REF_RE.test(ref)).toBe(true);
    }
  });

  test("the companion predicate encodes one rule for every surface", () => {
    // click: ref required, no x/y.
    expect(actCompanionsOk("click", "e1", undefined, undefined, undefined, undefined)).toBe(true);
    expect(actCompanionsOk("click", undefined, undefined, undefined, undefined, undefined)).toBe(
      false,
    );
    expect(actCompanionsOk("click", "e1", undefined, undefined, 1, undefined)).toBe(false);
    // fill/type: ref+text required, no x/y.
    expect(actCompanionsOk("fill", "e1", "a", undefined, undefined, undefined)).toBe(true);
    expect(actCompanionsOk("fill", "e1", undefined, undefined, undefined, undefined)).toBe(false);
    expect(actCompanionsOk("type", "e1", "a", undefined, undefined, undefined)).toBe(true);
    expect(actCompanionsOk("type", "e1", undefined, undefined, undefined, undefined)).toBe(false);
    // press: ref+key required, no x/y.
    expect(actCompanionsOk("press", "e1", undefined, "Enter", undefined, undefined)).toBe(true);
    expect(actCompanionsOk("press", "e1", undefined, undefined, undefined, undefined)).toBe(false);
    // click_at: x+y required, no ref/text/key.
    expect(actCompanionsOk("click_at", undefined, undefined, undefined, 1, 2)).toBe(true);
    expect(actCompanionsOk("click_at", undefined, undefined, undefined, 1, undefined)).toBe(false);
    expect(actCompanionsOk("click_at", "e1", undefined, undefined, 1, 2)).toBe(false);
    expect(actCompanionsOk("click_at", undefined, "a", undefined, 1, 2)).toBe(false);
    expect(actCompanionsOk("click_at", undefined, undefined, "Enter", 1, 2)).toBe(false);
    // Unknown actions fail closed.
    expect(actCompanionsOk("evaluate", "e1", undefined, undefined, undefined, undefined)).toBe(
      false,
    );
  });

  test("the companion message keeps the substrings surface tests match on", () => {
    for (const substring of [
      "ref is required",
      "fill/type need ref+text",
      "press needs ref+key",
      "click_at needs x+y and no ref/text/key",
    ]) {
      expect(ACT_COMPANIONS_MESSAGE).toContain(substring);
    }
  });
});

describe("BrowserActFieldsDto", () => {
  test("accepts each action with its required companions", () => {
    expect(BrowserActFieldsDto.validate({ action: "click", ref: "e1" }).ok).toBe(true);
    expect(BrowserActFieldsDto.validate({ action: "fill", ref: "e1", text: "a" }).ok).toBe(true);
    expect(BrowserActFieldsDto.validate({ action: "type", ref: "e1", text: "a" }).ok).toBe(true);
    expect(BrowserActFieldsDto.validate({ action: "press", ref: "e1", key: "Enter" }).ok).toBe(
      true,
    );
    expect(BrowserActFieldsDto.validate({ action: "click_at", x: 350, y: 175 }).ok).toBe(true);
  });

  test("rejects unknown actions with the actions message", () => {
    const r = BrowserActFieldsDto.validate({ action: "evaluate", ref: "e1" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_ACT_ACTIONS_MESSAGE);
  });

  test("rejects missing companions with the shared companion message", () => {
    for (const body of [
      { action: "click" },
      { action: "fill", ref: "e1" },
      { action: "type", ref: "e1" },
      { action: "press", ref: "e1" },
      { action: "click_at" },
      { action: "click_at", x: 1 },
      { action: "click_at", x: 1, y: 2, ref: "e1" },
      { action: "click", ref: "e1", x: 1, y: 2 },
    ]) {
      const r = BrowserActFieldsDto.validate(body);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(ACT_COMPANIONS_MESSAGE);
    }
  });

  test("rejects malformed refs with the ref message", () => {
    const r = BrowserActFieldsDto.validate({ action: "click", ref: "#btn" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_REF_MESSAGE);
  });

  test("enforces the text and key length caps", () => {
    expect(
      BrowserActFieldsDto.validate({ action: "fill", ref: "e1", text: "a".repeat(4096) }).ok,
    ).toBe(true);
    expect(
      BrowserActFieldsDto.validate({ action: "fill", ref: "e1", text: "a".repeat(4097) }).ok,
    ).toBe(false);
    expect(
      BrowserActFieldsDto.validate({ action: "press", ref: "e1", key: "a".repeat(64) }).ok,
    ).toBe(true);
    expect(
      BrowserActFieldsDto.validate({ action: "press", ref: "e1", key: "a".repeat(65) }).ok,
    ).toBe(false);
  });

  test("enforces the click_at coordinate caps and integer shape", () => {
    expect(BrowserActFieldsDto.validate({ action: "click_at", x: 0, y: 0 }).ok).toBe(true);
    expect(
      BrowserActFieldsDto.validate({ action: "click_at", x: MAX_CLICK_COORD, y: MAX_CLICK_COORD })
        .ok,
    ).toBe(true);
    // All of these pass the companion rule (x+y present, no ref/text/key) and
    // then fail the coordinate field checks with the shared coordinate message.
    for (const body of [
      { action: "click_at", x: -1, y: 1 },
      { action: "click_at", x: 1.5, y: 1 },
      { action: "click_at", x: "1", y: 1 },
      { action: "click_at", x: MAX_CLICK_COORD + 1, y: 1 },
      { action: "click_at", x: Number.NaN, y: 0 },
    ]) {
      const r = BrowserActFieldsDto.validate(body);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(CLICK_COORD_MESSAGE);
    }
  });

  test("rejects unknown keys (STRICT)", () => {
    const r = BrowserActFieldsDto.validate({ action: "click", ref: "e1", extra: 1 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.code).toBe("unknownKey");
  });

  test("rejects non-object input", () => {
    expect(BrowserActFieldsDto.validate(null).ok).toBe(false);
    expect(BrowserActFieldsDto.validate("click").ok).toBe(false);
    expect(BrowserActFieldsDto.validate([1]).ok).toBe(false);
  });
});

describe("browser profile contract (Phase 1 persistent sessions)", () => {
  test("the profile name shape accepts plain handles and rejects path/option shapes", () => {
    for (const name of ["work", "Work-1", "site.a", "a", "x".repeat(64), "9lives"]) {
      expect(BROWSER_PROFILE_NAME_RE.test(name)).toBe(true);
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
      expect(BROWSER_PROFILE_NAME_RE.test(name)).toBe(false);
    }
  });

  test("BrowserOpenProfileFieldsDto: absent profile is fine, a bad one fails with the shared message", () => {
    expect(BrowserOpenProfileFieldsDto.validate({}).ok).toBe(true);
    expect(BrowserOpenProfileFieldsDto.validate({ profile: "work" }).ok).toBe(true);
    const bad = BrowserOpenProfileFieldsDto.validate({ profile: "../etc" });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.issues[0]?.message).toBe(BROWSER_PROFILE_NAME_MESSAGE);
    const wrongType = BrowserOpenProfileFieldsDto.validate({ profile: 42 });
    expect(wrongType.ok).toBe(false);
  });

  test("BrowserOpenProfileFieldsDto rejects unknown keys (STRICT)", () => {
    const r = BrowserOpenProfileFieldsDto.validate({ profile: "work", extra: 1 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.code).toBe("unknownKey");
  });

  test("BrowserProfileNameFieldsDto: profile is required", () => {
    expect(BrowserProfileNameFieldsDto.validate({}).ok).toBe(false);
    expect(BrowserProfileNameFieldsDto.validate({ profile: "work" }).ok).toBe(true);
    const bad = BrowserProfileNameFieldsDto.validate({ profile: "" });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.issues[0]?.message).toBe(BROWSER_PROFILE_NAME_MESSAGE);
  });

  test("a subclass adds its own fields and inherits the profile constraint", () => {
    class ExtendedDto extends BrowserOpenProfileFieldsDto {
      @IsBoolean()
      @IsOptional()
      recordVideo?: boolean;
    }
    expect(ExtendedDto.validate({ profile: "work", recordVideo: true }).ok).toBe(true);
    expect(ExtendedDto.validate({ profile: "bad name", recordVideo: true }).ok).toBe(false);
    expect(ExtendedDto.validate({ recordVideo: true }).ok).toBe(true);
  });

  test("the profileStatus vocabulary is exactly created/restored", () => {
    expect([...BROWSER_PROFILE_STATUSES]).toEqual(["created", "restored"]);
  });

  test("the fill-status vocabulary is exactly filled/no_form/challenge (SSOT-09)", () => {
    expect([...BROWSER_FILL_STATUSES]).toEqual(["filled", "no_form", "challenge"]);
  });

  test("the challenge-kind vocabulary is exactly cloudflare/anubis/generic (SSOT-09)", () => {
    expect([...BROWSER_CHALLENGE_KINDS]).toEqual(["cloudflare", "anubis", "generic"]);
  });
});

// ---------------------------------------------------------------------------
// SpeedUp Phase 2: browser_navigate shared fields (waitUntil/includeSnapshot)
// ---------------------------------------------------------------------------

describe("browser-navigate shared fields (SpeedUp Phase 2)", () => {
  test("the waitUntil vocabulary is exactly load/domcontentloaded (never networkidle)", () => {
    expect([...BROWSER_WAIT_UNTIL_VALUES]).toEqual(["load", "domcontentloaded"]);
  });

  test("accepts the url alone (backward-compatible default)", () => {
    const r = BrowserNavigateFieldsDto.validate({ url: "https://example.com/" });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.waitUntil).toBeUndefined();
      expect(r.value.includeSnapshot).toBeUndefined();
    }
  });

  test("accepts waitUntil load/domcontentloaded and includeSnapshot true", () => {
    expect(
      BrowserNavigateFieldsDto.validate({
        url: "https://example.com/",
        waitUntil: "load",
      }).ok,
    ).toBe(true);
    expect(
      BrowserNavigateFieldsDto.validate({
        url: "https://example.com/",
        waitUntil: "domcontentloaded",
        includeSnapshot: true,
      }).ok,
    ).toBe(true);
  });

  test("rejects networkidle and unknown waitUntil values with the shared message", () => {
    for (const waitUntil of ["networkidle", "commit", "Load", ""]) {
      const r = BrowserNavigateFieldsDto.validate({ url: "https://example.com/", waitUntil });
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_WAIT_UNTIL_MESSAGE);
    }
  });

  test("rejects a non-boolean includeSnapshot with the shared message", () => {
    const r = BrowserNavigateFieldsDto.validate({
      url: "https://example.com/",
      includeSnapshot: "yes",
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_INCLUDE_SNAPSHOT_MESSAGE);
  });

  test("keeps the https url shape constraint with the shared message", () => {
    const r = BrowserNavigateFieldsDto.validate({ url: "http://example.com/" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_NAVIGATE_URL_MESSAGE);
  });

  test("rejects unknown keys (strict)", () => {
    expect(BrowserNavigateFieldsDto.validate({ url: "https://example.com/", bogus: 1 }).ok).toBe(
      false,
    );
  });
});

// ---------------------------------------------------------------------------
// SpeedUp Phase 2: batched actions[] on browser_act (BrowserActInputDto)
// ---------------------------------------------------------------------------

describe("browser-act single-or-batch input (SpeedUp Phase 2)", () => {
  test("the mode rule encodes exactly-one-of and mutual exclusivity", () => {
    expect(actModeOk({ action: "click", ref: "e1" })).toBe(true);
    expect(actModeOk({ actions: [{ action: "click", ref: "e1" }] })).toBe(true);
    expect(actModeOk({})).toBe(false);
    expect(actModeOk({ action: "click", ref: "e1", actions: [{ action: "click" }] })).toBe(false);
    expect(actModeOk({ actions: [{ action: "click" }], ref: "e1" })).toBe(false);
    expect(actModeOk({ actions: [] })).toBe(false);
    expect(actModeOk({ actions: [{ action: "click" }], x: 1 })).toBe(false);
  });

  test("single-action mode is strictly backward-compatible", () => {
    expect(BrowserActInputDto.validate({ action: "click", ref: "e1" }).ok).toBe(true);
    expect(BrowserActInputDto.validate({ action: "fill", ref: "e1", text: "a" }).ok).toBe(true);
    expect(BrowserActInputDto.validate({ action: "type", ref: "e1", text: "a" }).ok).toBe(true);
    expect(BrowserActInputDto.validate({ action: "press", ref: "e1", key: "Enter" }).ok).toBe(true);
    expect(BrowserActInputDto.validate({ action: "click_at", x: 1, y: 2 }).ok).toBe(true);
    // Missing companions still fail with the shared companion message.
    const r = BrowserActInputDto.validate({ action: "click" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(ACT_COMPANIONS_MESSAGE);
    // Unknown actions still fail with the actions message.
    const bad = BrowserActInputDto.validate({ action: "evaluate", ref: "e1" });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.issues[0]?.message).toBe(BROWSER_ACT_ACTIONS_MESSAGE);
  });

  test("neither action nor actions fails with the mode message", () => {
    const r = BrowserActInputDto.validate({});
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(ACT_MODE_MESSAGE);
  });

  test("action combined with actions fails with the mode message", () => {
    const r = BrowserActInputDto.validate({
      action: "click",
      ref: "e1",
      actions: [{ action: "click", ref: "e2" }],
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(ACT_MODE_MESSAGE);
  });

  test("actions combined with any single-action companion fails with the mode message", () => {
    for (const extra of [{ ref: "e1" }, { text: "a" }, { key: "Enter" }, { x: 1 }, { y: 2 }]) {
      const r = BrowserActInputDto.validate({
        actions: [{ action: "click", ref: "e1" }],
        ...extra,
      });
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(ACT_MODE_MESSAGE);
    }
  });

  test("an empty actions array fails with the mode message", () => {
    const r = BrowserActInputDto.validate({ actions: [] });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(ACT_MODE_MESSAGE);
  });

  test("a valid batch passes and parses every item", () => {
    const r = BrowserActInputDto.validate({
      actions: [
        { action: "fill", ref: "e1", text: "alice" },
        { action: "press", ref: "e1", key: "Enter" },
        { action: "click_at", x: 10, y: 20 },
      ],
      includeSnapshot: true,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.action).toBeUndefined();
      expect(r.value.actions?.length).toBe(3);
      expect(r.value.actions?.[0]).toEqual({ action: "fill", ref: "e1", text: "alice" });
      expect(r.value.includeSnapshot).toBe(true);
    }
  });

  test("a batch item missing its companions fails with the companion message at the item path", () => {
    const r = BrowserActInputDto.validate({ actions: [{ action: "click" }] });
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.issues[0]?.message).toBe(ACT_COMPANIONS_MESSAGE);
      expect(r.issues[0]?.path).toContain("actions[0]");
    }
  });

  test("a batch item with an unknown action fails on the whitelist", () => {
    const r = BrowserActInputDto.validate({ actions: [{ action: "evaluate", ref: "e1" }] });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_ACT_ACTIONS_MESSAGE);
  });

  test("batch items reject unknown keys (strict policy inherited)", () => {
    const r = BrowserActInputDto.validate({
      actions: [{ action: "click", ref: "e1", bogus: 1 }],
    });
    expect(r.ok).toBe(false);
  });

  test("the batch size is capped at MAX_BATCH_ACTIONS", () => {
    expect(MAX_BATCH_ACTIONS).toBe(16);
    const atCap = Array.from({ length: MAX_BATCH_ACTIONS }, () => ({ action: "click", ref: "e1" }));
    expect(BrowserActInputDto.validate({ actions: atCap }).ok).toBe(true);
    const overCap = Array.from({ length: MAX_BATCH_ACTIONS + 1 }, () => ({
      action: "click",
      ref: "e1",
    }));
    expect(BrowserActInputDto.validate({ actions: overCap }).ok).toBe(false);
  });

  test("a non-array actions value fails", () => {
    expect(BrowserActInputDto.validate({ actions: "nope" }).ok).toBe(false);
    expect(BrowserActInputDto.validate({ actions: { action: "click" } }).ok).toBe(false);
  });

  test("includeSnapshot is optional in both modes and must be boolean", () => {
    expect(
      BrowserActInputDto.validate({ action: "click", ref: "e1", includeSnapshot: true }).ok,
    ).toBe(true);
    expect(
      BrowserActInputDto.validate({
        actions: [{ action: "click", ref: "e1" }],
        includeSnapshot: false,
      }).ok,
    ).toBe(true);
    const r = BrowserActInputDto.validate({ action: "click", ref: "e1", includeSnapshot: "yes" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_INCLUDE_SNAPSHOT_MESSAGE);
  });

  test("the single-action contract (BrowserActFieldsDto) is unchanged and serves as the item shape", () => {
    expect(BrowserActFieldsDto.validate({ action: "click", ref: "e1" }).ok).toBe(true);
    expect(BrowserActFieldsDto.validate({}).ok).toBe(false);
    // A batch item must not itself carry a nested actions array.
    expect(BrowserActFieldsDto.validate({ action: "click", ref: "e1", actions: [] }).ok).toBe(
      false,
    );
  });
});

describe("browser-snapshot shared fields (0.9.2 compact interactive-only snapshot)", () => {
  test("the mode whitelist is exactly full/compact/interactive/diff (0.9.21)", () => {
    expect([...BROWSER_SNAPSHOT_MODES]).toEqual(["full", "compact", "interactive", "diff"]);
  });

  test("0.9.21: the diff mode is accepted on every surface and keeps the companion rule", () => {
    // Standalone snapshot fields.
    const snap = BrowserSnapshotFieldsDto.validate({ mode: "diff" });
    expect(snap.ok).toBe(true);
    if (snap.ok) expect(snap.value.mode).toBe("diff");
    // Navigate / reload / act inherit the whitelist through the shared DTOs.
    expect(
      BrowserNavigateFieldsDto.validate({
        url: "https://example.com/",
        includeSnapshot: true,
        snapshotMode: "diff",
      }).ok,
    ).toBe(true);
    expect(
      BrowserReloadFieldsDto.validate({ includeSnapshot: true, snapshotMode: "diff" }).ok,
    ).toBe(true);
    expect(
      BrowserActInputDto.validate({
        action: "click",
        ref: "e1",
        includeSnapshot: true,
        snapshotMode: "diff",
      }).ok,
    ).toBe(true);
    // The companion rule still rejects an explicit includeSnapshot: false.
    const rejected = BrowserActInputDto.validate({
      action: "click",
      ref: "e1",
      includeSnapshot: false,
      snapshotMode: "diff",
    });
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) {
      expect(rejected.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE);
    }
    expect(snapshotModeCompanionOk({ snapshotMode: "diff" })).toBe(true);
    expect(snapshotModeCompanionOk({ snapshotMode: "diff", includeSnapshot: false })).toBe(false);
  });

  test("BrowserSnapshotFieldsDto accepts an empty body (backward-compatible default)", () => {
    const r = BrowserSnapshotFieldsDto.validate({});
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.mode).toBeUndefined();
      expect(r.value.maxDepth).toBeUndefined();
    }
  });

  test("BrowserSnapshotFieldsDto accepts every whitelisted mode", () => {
    for (const mode of BROWSER_SNAPSHOT_MODES) {
      const r = BrowserSnapshotFieldsDto.validate({ mode });
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.value.mode).toBe(mode);
    }
  });

  test("BrowserSnapshotFieldsDto rejects a non-whitelisted mode with the mode message", () => {
    const r = BrowserSnapshotFieldsDto.validate({ mode: "minimal" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MODE_MESSAGE);
    expect(BrowserSnapshotFieldsDto.validate({ mode: 1 }).ok).toBe(false);
    expect(BrowserSnapshotFieldsDto.validate({ mode: null }).ok).toBe(false);
  });

  test("BrowserSnapshotFieldsDto enforces the maxDepth bounds", () => {
    expect(MAX_SNAPSHOT_DEPTH).toBe(32);
    expect(BrowserSnapshotFieldsDto.validate({ maxDepth: 1 }).ok).toBe(true);
    expect(BrowserSnapshotFieldsDto.validate({ maxDepth: MAX_SNAPSHOT_DEPTH }).ok).toBe(true);
    for (const maxDepth of [0, -1, MAX_SNAPSHOT_DEPTH + 1, 1.5, "3", null]) {
      const r = BrowserSnapshotFieldsDto.validate({ maxDepth });
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MAX_DEPTH_MESSAGE);
    }
  });

  test("BrowserSnapshotFieldsDto rejects unknown keys (strict policy)", () => {
    expect(BrowserSnapshotFieldsDto.validate({ mode: "full", bogus: 1 }).ok).toBe(false);
    expect(BrowserSnapshotFieldsDto.validate({ selector: ".foo" }).ok).toBe(false);
  });

  test("the snapshotMode companion predicate encodes one rule for every surface", () => {
    expect(snapshotModeCompanionOk({})).toBe(true);
    expect(snapshotModeCompanionOk({ includeSnapshot: true })).toBe(true);
    expect(snapshotModeCompanionOk({ snapshotMode: "compact", includeSnapshot: true })).toBe(true);
    // 0.9.7: a mode with includeSnapshot omitted is accepted (normalized to
    // true by every surface); only an explicit false + mode is rejected.
    expect(snapshotModeCompanionOk({ snapshotMode: "interactive" })).toBe(true);
    expect(snapshotModeCompanionOk({ snapshotMode: "full", includeSnapshot: false })).toBe(false);
  });

  test("normalizeSnapshotCompanion implies includeSnapshot from snapshotMode", () => {
    // The input type is widened so the normalized includeSnapshot is visible
    // on the return type (the generic preserves the caller's field set).
    type SnapFields = { includeSnapshot?: boolean; snapshotMode?: BrowserSnapshotMode };
    const modeOnly: SnapFields = { snapshotMode: "compact" };
    expect(normalizeSnapshotCompanion(modeOnly)).toEqual({
      snapshotMode: "compact",
      includeSnapshot: true,
    });
    const explicitTrue: SnapFields = { snapshotMode: "interactive", includeSnapshot: true };
    expect(normalizeSnapshotCompanion(explicitTrue)).toEqual({
      snapshotMode: "interactive",
      includeSnapshot: true,
    });
    expect(normalizeSnapshotCompanion({} as SnapFields)).toEqual({});
    expect(normalizeSnapshotCompanion({ includeSnapshot: false } as SnapFields)).toEqual({
      includeSnapshot: false,
    });
    // An explicit false is never normalized (the companion rule rejects it
    // before this helper runs); the helper leaves it untouched.
    const explicitFalse: SnapFields = { snapshotMode: "full", includeSnapshot: false };
    expect(normalizeSnapshotCompanion(explicitFalse)).toEqual({
      snapshotMode: "full",
      includeSnapshot: false,
    });
  });
});

describe("snapshotMode on browser_navigate (0.9.2)", () => {
  const url = "https://example.com/";

  test("accepts snapshotMode together with includeSnapshot: true", () => {
    for (const snapshotMode of BROWSER_SNAPSHOT_MODES) {
      const r = BrowserNavigateFieldsDto.validate({ url, includeSnapshot: true, snapshotMode });
      expect(r.ok).toBe(true);
      if (r.ok) expect(r.value.snapshotMode).toBe(snapshotMode);
    }
  });

  test("accepts snapshotMode with includeSnapshot omitted (0.9.7: the mode implies the snapshot)", () => {
    const r = BrowserNavigateFieldsDto.validate({ url, snapshotMode: "compact" });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.snapshotMode).toBe("compact");
  });

  test("rejects snapshotMode with an explicit includeSnapshot: false (contradictory)", () => {
    const rFalse = BrowserNavigateFieldsDto.validate({
      url,
      includeSnapshot: false,
      snapshotMode: "interactive",
    });
    expect(rFalse.ok).toBe(false);
    if (!rFalse.ok) {
      expect(rFalse.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE);
    }
  });

  test("rejects a non-whitelisted snapshotMode with the included-mode message", () => {
    const r = BrowserNavigateFieldsDto.validate({
      url,
      includeSnapshot: true,
      snapshotMode: "minimal",
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE);
  });

  test("omitted snapshotMode keeps the pre-0.9.2 shapes valid", () => {
    expect(BrowserNavigateFieldsDto.validate({ url }).ok).toBe(true);
    expect(BrowserNavigateFieldsDto.validate({ url, includeSnapshot: true }).ok).toBe(true);
    expect(BrowserNavigateFieldsDto.validate({ url, waitUntil: "domcontentloaded" }).ok).toBe(true);
  });

  test("maxDepth is not part of the navigate contract (unknown key, strict)", () => {
    expect(BrowserNavigateFieldsDto.validate({ url, includeSnapshot: true, maxDepth: 3 }).ok).toBe(
      false,
    );
  });
});

describe("snapshotMode on browser_act (0.9.2)", () => {
  test("accepts snapshotMode with includeSnapshot in single-action mode", () => {
    const r = BrowserActInputDto.validate({
      action: "click",
      ref: "e1",
      includeSnapshot: true,
      snapshotMode: "interactive",
    });
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.snapshotMode).toBe("interactive");
  });

  test("accepts snapshotMode with includeSnapshot in batched mode", () => {
    const r = BrowserActInputDto.validate({
      actions: [{ action: "click", ref: "e1" }],
      includeSnapshot: true,
      snapshotMode: "compact",
    });
    expect(r.ok).toBe(true);
  });

  test("accepts snapshotMode with includeSnapshot omitted in both modes (0.9.7)", () => {
    const single = BrowserActInputDto.validate({
      action: "click",
      ref: "e1",
      snapshotMode: "full",
    });
    expect(single.ok).toBe(true);
    const batch = BrowserActInputDto.validate({
      actions: [{ action: "click", ref: "e1" }],
      snapshotMode: "compact",
    });
    expect(batch.ok).toBe(true);
  });

  test("rejects snapshotMode with an explicit includeSnapshot: false in both modes", () => {
    const single = BrowserActInputDto.validate({
      action: "click",
      ref: "e1",
      includeSnapshot: false,
      snapshotMode: "full",
    });
    expect(single.ok).toBe(false);
    if (!single.ok) {
      expect(single.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE);
    }
    const batch = BrowserActInputDto.validate({
      actions: [{ action: "click", ref: "e1" }],
      includeSnapshot: false,
      snapshotMode: "compact",
    });
    expect(batch.ok).toBe(false);
    if (!batch.ok) {
      expect(batch.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE);
    }
  });

  test("rejects a non-whitelisted snapshotMode with the included-mode message", () => {
    const r = BrowserActInputDto.validate({
      action: "click",
      ref: "e1",
      includeSnapshot: true,
      snapshotMode: "minimal",
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE);
  });

  test("omitted snapshotMode keeps the pre-0.9.2 shapes valid", () => {
    expect(BrowserActInputDto.validate({ action: "click", ref: "e1" }).ok).toBe(true);
    expect(
      BrowserActInputDto.validate({ action: "click", ref: "e1", includeSnapshot: true }).ok,
    ).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 0.9.3 inline visual feedback: autoScreenshot (browser_open) and
// includeScreenshot (browser_navigate / browser_act)
// ---------------------------------------------------------------------------

describe("0.9.3 inline visual feedback fields", () => {
  test("the autoScreenshot vocabulary is exactly off/on_change", () => {
    expect([...BROWSER_AUTO_SCREENSHOT_MODES]).toEqual(["off", "on_change"]);
  });

  test("BrowserOpenProfileFieldsDto: absent autoScreenshot stays valid (Hub resolves the default)", () => {
    const r = BrowserOpenProfileFieldsDto.validate({});
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.autoScreenshot).toBeUndefined();
  });

  test("BrowserOpenProfileFieldsDto accepts off/on_change and rejects other values", () => {
    expect(BrowserOpenProfileFieldsDto.validate({ autoScreenshot: "off" }).ok).toBe(true);
    expect(BrowserOpenProfileFieldsDto.validate({ autoScreenshot: "on_change" }).ok).toBe(true);
    for (const autoScreenshot of ["onchange", "always", "ON_CHANGE", ""]) {
      const r = BrowserOpenProfileFieldsDto.validate({ autoScreenshot });
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_AUTO_SCREENSHOT_MESSAGE);
    }
    const wrongType = BrowserOpenProfileFieldsDto.validate({ autoScreenshot: true });
    expect(wrongType.ok).toBe(false);
    if (!wrongType.ok) expect(wrongType.issues[0]?.message).toBe(BROWSER_AUTO_SCREENSHOT_MESSAGE);
  });

  test("BrowserOpenProfileFieldsDto still rejects unknown keys (STRICT)", () => {
    expect(BrowserOpenProfileFieldsDto.validate({ autoScreenshot: "off", bogus: 1 }).ok).toBe(
      false,
    );
  });

  test("BrowserNavigateFieldsDto accepts includeScreenshot and rejects non-booleans", () => {
    const absent = BrowserNavigateFieldsDto.validate({ url: "https://example.com/" });
    expect(absent.ok).toBe(true);
    if (absent.ok) expect(absent.value.includeScreenshot).toBeUndefined();
    expect(
      BrowserNavigateFieldsDto.validate({
        url: "https://example.com/",
        includeScreenshot: true,
      }).ok,
    ).toBe(true);
    expect(
      BrowserNavigateFieldsDto.validate({
        url: "https://example.com/",
        includeSnapshot: true,
        includeScreenshot: true,
      }).ok,
    ).toBe(true);
    const r = BrowserNavigateFieldsDto.validate({
      url: "https://example.com/",
      includeScreenshot: "yes",
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_INCLUDE_SCREENSHOT_MESSAGE);
  });

  test("BrowserActInputDto accepts includeScreenshot in single and batch mode", () => {
    expect(
      BrowserActInputDto.validate({ action: "click", ref: "e1", includeScreenshot: true }).ok,
    ).toBe(true);
    expect(
      BrowserActInputDto.validate({
        actions: [{ action: "click", ref: "e1" }],
        includeScreenshot: true,
      }).ok,
    ).toBe(true);
    // includeScreenshot is not one of the mutually-exclusive single-action
    // fields: it never disturbs the single-or-batch mode rule.
    expect(
      BrowserActInputDto.validate({
        action: "click",
        ref: "e1",
        actions: [{ action: "click", ref: "e1" }],
        includeScreenshot: true,
      }).ok,
    ).toBe(false);
    const r = BrowserActInputDto.validate({ action: "click", ref: "e1", includeScreenshot: 1 });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_INCLUDE_SCREENSHOT_MESSAGE);
  });
});

// --- 0.9.18 egress identity: shared locale/timezone validators + geo-JSON DTO ---

describe("0.9.18 egress identity validators (locale/timezone/geo-JSON)", () => {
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
      expect(LOCALE_BCP47_RE.test(good)).toBe(true);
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
      expect(LOCALE_BCP47_RE.test(bad)).toBe(false);
    }
  });

  test("isValidIanaTimezone accepts real IANA zones and rejects bogus ones", () => {
    for (const good of ["Europe/Warsaw", "America/New_York", "UTC", "Asia/Tokyo", "Etc/UTC"]) {
      expect(isValidIanaTimezone(good)).toBe(true);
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
      expect(isValidIanaTimezone(bad)).toBe(false);
    }
  });

  test("EgressGeoJsonDto accepts a well-formed geo answer and strips extra keys", () => {
    const r = EgressGeoJsonDto.validate({
      ip: "203.0.113.7",
      timezone: "Europe/Warsaw",
      country_code: "PL",
      city: "Gdansk",
      latitude: 54.35,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.ip).toBe("203.0.113.7");
      expect(r.value.timezone).toBe("Europe/Warsaw");
      expect(r.value.country_code).toBe("PL");
      expect("city" in r.value).toBe(false);
    }
    // IPv6 answers (dual-stack egress) are valid too.
    expect(
      EgressGeoJsonDto.validate({
        ip: "2a02:a312:c280:4c00:a21e:bff:fe15:c70c",
        timezone: "Europe/Warsaw",
        country_code: "PL",
      }).ok,
    ).toBe(true);
    // IPv4-mapped IPv6 literal shape passes the DTO (the worker normalizes).
    expect(
      EgressGeoJsonDto.validate({
        ip: "::ffff:203.0.113.7",
        timezone: "UTC",
        country_code: "US",
      }).ok,
    ).toBe(true);
  });

  test("EgressGeoJsonDto rejects malformed geo answers (untrusted third-party input)", () => {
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
      expect(EgressGeoJsonDto.validate(bad).ok).toBe(false);
    }
  });
});

describe("browser-act drag action (0.9.19)", () => {
  const refFrom = { ref: "e1" };
  const refTo = { ref: "f2e3" };
  const coordFrom = { x: 100, y: 200 };
  const coordTo = { x: 300, y: 400 };

  test("accepts all four endpoint combinations in single-action mode", () => {
    for (const [from, to] of [
      [refFrom, refTo],
      [refFrom, coordTo],
      [coordFrom, refTo],
      [coordFrom, coordTo],
    ]) {
      expect(BrowserActFieldsDto.validate({ action: "drag", from, to }).ok).toBe(true);
      expect(BrowserActInputDto.validate({ action: "drag", from, to }).ok).toBe(true);
    }
  });

  test("accepts drag inside an actions[] batch", () => {
    const r = BrowserActInputDto.validate({
      actions: [
        { action: "click", ref: "e1" },
        { action: "drag", from: refFrom, to: coordTo, steps: 12 },
      ],
    });
    expect(r.ok).toBe(true);
  });

  test("accepts the optional steps hint within 1..64 and rejects out-of-range shapes", () => {
    expect(
      BrowserActFieldsDto.validate({ action: "drag", from: refFrom, to: refTo, steps: 1 }).ok,
    ).toBe(true);
    expect(
      BrowserActFieldsDto.validate({
        action: "drag",
        from: refFrom,
        to: refTo,
        steps: MAX_DRAG_STEPS,
      }).ok,
    ).toBe(true);
    for (const steps of [0, MAX_DRAG_STEPS + 1, 1.5, "8", -3]) {
      const r = BrowserActFieldsDto.validate({ action: "drag", from: refFrom, to: refTo, steps });
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(DRAG_STEPS_MESSAGE);
    }
  });

  test("rejects drag without from or without to (absent endpoints cannot short-circuit the rule)", () => {
    const noFrom = BrowserActFieldsDto.validate({ action: "drag", to: refTo });
    expect(noFrom.ok).toBe(false);
    if (!noFrom.ok) expect(noFrom.issues[0]?.message).toBe(DRAG_FROM_MESSAGE);
    const noTo = BrowserActFieldsDto.validate({ action: "drag", from: refFrom });
    expect(noTo.ok).toBe(false);
    if (!noTo.ok) expect(noTo.issues[0]?.message).toBe(DRAG_TO_MESSAGE);
    const neither = BrowserActInputDto.validate({ action: "drag" });
    expect(neither.ok).toBe(false);
    if (!neither.ok) expect(neither.issues[0]?.message).toBe(DRAG_FROM_MESSAGE);
  });

  test("rejects drag carrying top-level ref/text/key/x/y", () => {
    for (const extra of [
      { ref: "e1" },
      { text: "a" },
      { key: "Enter" },
      { x: 1 },
      { y: 2 },
      { x: 1, y: 2 },
    ]) {
      const r = BrowserActFieldsDto.validate({
        action: "drag",
        from: refFrom,
        to: refTo,
        ...extra,
      });
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(ACT_COMPANIONS_MESSAGE);
    }
  });

  test("rejects from/to/steps on every non-drag action", () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ action: "click", ref: "e1", from: refFrom }, DRAG_FROM_MESSAGE],
      [{ action: "click", ref: "e1", to: refTo }, DRAG_TO_MESSAGE],
      [{ action: "click", ref: "e1", steps: 4 }, DRAG_STEPS_COMPANION_MESSAGE],
      [{ action: "fill", ref: "e1", text: "a", from: refFrom }, DRAG_FROM_MESSAGE],
      [{ action: "press", ref: "e1", key: "Enter", to: coordTo }, DRAG_TO_MESSAGE],
      [{ action: "click_at", x: 1, y: 2, steps: 4 }, DRAG_STEPS_COMPANION_MESSAGE],
    ];
    for (const [body, message] of cases) {
      const r = BrowserActFieldsDto.validate(body);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(message);
    }
  });

  test("rejects actions[] combined with top-level drag fields (mode rule)", () => {
    for (const extra of [{ from: refFrom }, { to: refTo }, { steps: 4 }]) {
      const r = BrowserActInputDto.validate({
        actions: [{ action: "click", ref: "e1" }],
        ...extra,
      });
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(ACT_MODE_MESSAGE);
    }
  });

  test("endpoint rule: exactly one of ref or x+y per endpoint", () => {
    expect(dragEndpointOk({ ref: "e1" })).toBe(true);
    expect(dragEndpointOk({ x: 1, y: 2 })).toBe(true);
    expect(dragEndpointOk({ ref: "e1", x: 1, y: 2 })).toBe(false);
    expect(dragEndpointOk({ ref: "e1", x: 1 })).toBe(false);
    expect(dragEndpointOk({ x: 1 })).toBe(false);
    expect(dragEndpointOk({ y: 2 })).toBe(false);
    expect(dragEndpointOk({})).toBe(false);
    for (const endpoint of [
      { ref: "e1", x: 1, y: 2 },
      { x: 1 },
      { y: 2 },
      {},
      { ref: "e1", y: 2 },
    ]) {
      const r = BrowserDragEndpointDto.validate(endpoint);
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.message).toBe(DRAG_ENDPOINT_MESSAGE);
    }
  });

  test("endpoint field shapes: ref regex, coordinate caps, strict unknown keys", () => {
    const badRef = BrowserActFieldsDto.validate({
      action: "drag",
      from: { ref: "#btn" },
      to: refTo,
    });
    expect(badRef.ok).toBe(false);
    if (!badRef.ok) expect(badRef.issues[0]?.message).toBe(BROWSER_REF_MESSAGE);

    const badCoord = BrowserActFieldsDto.validate({
      action: "drag",
      from: coordFrom,
      to: { x: MAX_CLICK_COORD + 1, y: 1 },
    });
    expect(badCoord.ok).toBe(false);
    if (!badCoord.ok) expect(badCoord.issues[0]?.message).toBe(CLICK_COORD_MESSAGE);

    const nonInteger = BrowserActFieldsDto.validate({
      action: "drag",
      from: { x: 1.5, y: 2 },
      to: refTo,
    });
    expect(nonInteger.ok).toBe(false);
    if (!nonInteger.ok) expect(nonInteger.issues[0]?.message).toBe(CLICK_COORD_MESSAGE);

    const unknownKey = BrowserActFieldsDto.validate({
      action: "drag",
      from: { ref: "e1", bogus: 1 },
      to: refTo,
    });
    expect(unknownKey.ok).toBe(false);
    if (!unknownKey.ok) expect(unknownKey.issues[0]?.code).toBe("unknownKey");

    const nonObject = BrowserActFieldsDto.validate({ action: "drag", from: "e1", to: refTo });
    expect(nonObject.ok).toBe(false);
  });

  test("dragFieldOk encodes the per-field companion rule", () => {
    expect(dragFieldOk({ action: "drag", from: { ref: "e1" } }, "from")).toBe(true);
    expect(dragFieldOk({ action: "drag" }, "from")).toBe(false);
    expect(dragFieldOk({ action: "drag" }, "steps")).toBe(true);
    expect(dragFieldOk({ action: "click", from: { ref: "e1" } }, "from")).toBe(false);
    expect(dragFieldOk({ action: "click" }, "from")).toBe(true);
    // Action absent: the mode rule (actModeOk) reports the conflict instead.
    expect(dragFieldOk({ actions: [], from: { ref: "e1" } }, "from")).toBe(true);
  });

  test("actCompanionsOk encodes the drag case and forbids drag fields elsewhere", () => {
    expect(
      actCompanionsOk(
        "drag",
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        { ref: "e1" },
        { x: 1, y: 2 },
      ),
    ).toBe(true);
    expect(
      actCompanionsOk("drag", undefined, undefined, undefined, undefined, undefined, undefined, {
        x: 1,
        y: 2,
      }),
    ).toBe(false);
    expect(
      actCompanionsOk(
        "drag",
        "e1",
        undefined,
        undefined,
        undefined,
        undefined,
        { ref: "e1" },
        { ref: "e2" },
      ),
    ).toBe(false);
    expect(actCompanionsOk("click", "e1", undefined, undefined, undefined, undefined)).toBe(true);
    expect(
      actCompanionsOk(
        "click",
        "e1",
        undefined,
        undefined,
        undefined,
        undefined,
        { ref: "e1" },
        undefined,
      ),
    ).toBe(false);
    expect(
      actCompanionsOk(
        "click",
        "e1",
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        undefined,
        4,
      ),
    ).toBe(false);
  });

  test("actModeOk treats from/to/steps as single-action fields", () => {
    expect(actModeOk({ actions: [{ action: "click", ref: "e1" }], from: { ref: "e1" } })).toBe(
      false,
    );
    expect(actModeOk({ actions: [{ action: "click", ref: "e1" }], steps: 4 })).toBe(false);
    expect(actModeOk({ action: "drag", from: { ref: "e1" }, to: { ref: "e2" } })).toBe(true);
  });

  test("old action inputs stay valid without any drag fields", () => {
    expect(BrowserActInputDto.validate({ action: "click", ref: "e1" }).ok).toBe(true);
    expect(BrowserActInputDto.validate({ action: "click_at", x: 1, y: 2 }).ok).toBe(true);
    expect(
      BrowserActInputDto.validate({ actions: [{ action: "press", ref: "e1", key: "Enter" }] }).ok,
    ).toBe(true);
  });
});

describe("browser-reload shared fields (0.9.19)", () => {
  test("accepts an empty options object (every field optional)", () => {
    expect(BrowserReloadFieldsDto.validate({}).ok).toBe(true);
  });

  test("accepts the whitelisted waitUntil values and rejects others", () => {
    for (const waitUntil of BROWSER_WAIT_UNTIL_VALUES) {
      expect(BrowserReloadFieldsDto.validate({ waitUntil }).ok).toBe(true);
    }
    const r = BrowserReloadFieldsDto.validate({ waitUntil: "networkidle" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_WAIT_UNTIL_MESSAGE);
  });

  test("enforces the boolean capture flags", () => {
    expect(
      BrowserReloadFieldsDto.validate({ includeSnapshot: true, includeScreenshot: false }).ok,
    ).toBe(true);
    const r = BrowserReloadFieldsDto.validate({ includeSnapshot: "yes" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_INCLUDE_SNAPSHOT_MESSAGE);
  });

  test("keeps the snapshotMode companion rule (mode implies the snapshot)", () => {
    expect(BrowserReloadFieldsDto.validate({ snapshotMode: "compact" }).ok).toBe(true);
    const r = BrowserReloadFieldsDto.validate({ snapshotMode: "compact", includeSnapshot: false });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MODE_REQUIRES_INCLUDE_MESSAGE);
    const bad = BrowserReloadFieldsDto.validate({ snapshotMode: "verbose" });
    expect(bad.ok).toBe(false);
    if (!bad.ok) expect(bad.issues[0]?.message).toBe(BROWSER_SNAPSHOT_MODE_INCLUDED_MESSAGE);
  });

  test("rejects url and unknown keys (STRICT — reload takes no target URL)", () => {
    const withUrl = BrowserReloadFieldsDto.validate({ url: "https://example.com/" });
    expect(withUrl.ok).toBe(false);
    if (!withUrl.ok) expect(withUrl.issues[0]?.code).toBe("unknownKey");
    const bogus = BrowserReloadFieldsDto.validate({ timeoutMs: 5000 });
    expect(bogus.ok).toBe(false);
    if (!bogus.ok) expect(bogus.issues[0]?.code).toBe("unknownKey");
  });
});
