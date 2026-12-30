/**
 * Unit tests for navigator DTOs (navigator/src/dto.ts).
 *
 * Every structured body the control API accepts is validated through these
 * DTOs. Tests cover the accepted shapes and the rejection cases for each
 * constraint (session id shape, proxy URL shape, navigate URL shape, aria
 * ref shape, action enum, field enum, expectedHost requirement, length caps).
 */
import { describe, expect, test } from "bun:test";
import { EgressGrantIdentityDto } from "@muzzle/protocol/egress-dto";
import {
  ActDto,
  EmptyBodyDto,
  FillSecretDto,
  NavigateDto,
  OpenSessionDto,
  ReloadDto,
  SessionPathDto,
  SnapshotDto,
} from "./dto";

describe("OpenSessionDto", () => {
  const validBody = {
    sessionId: "bs_abc-123",
    exclaveId: "ex_1",
    token: "a".repeat(64),
    grantExpiresAt: 1_800_000_000_000,
    hubBootId: "123e4567-e89b-42d3-a456-426614174000",
  };

  test("accepts a valid open session body", () => {
    const r = OpenSessionDto.validate(validBody);
    expect(r.ok).toBe(true);
  });

  test("accepts ignoreHTTPSErrors boolean", () => {
    const r = OpenSessionDto.validate({ ...validBody, ignoreHTTPSErrors: true });
    expect(r.ok).toBe(true);
  });

  test("0.9.3: accepts autoScreenshot off/on_change and rejects other values", () => {
    expect(OpenSessionDto.validate({ ...validBody, autoScreenshot: "off" }).ok).toBe(true);
    expect(OpenSessionDto.validate({ ...validBody, autoScreenshot: "on_change" }).ok).toBe(true);
    for (const bad of ["always", "ON_CHANGE", "", true, 1, null]) {
      expect(OpenSessionDto.validate({ ...validBody, autoScreenshot: bad }).ok).toBe(false);
    }
  });

  test("accepts a valid maxResultBytes budget and rejects invalid ones", () => {
    expect(OpenSessionDto.validate({ ...validBody, maxResultBytes: 120_000 }).ok).toBe(true);
    expect(OpenSessionDto.validate({ ...validBody, maxResultBytes: 1 }).ok).toBe(true);
    for (const bad of [0, -1, 1.5, "1000", 16 * 1024 * 1024 + 1, null]) {
      const r = OpenSessionDto.validate({ ...validBody, maxResultBytes: bad });
      expect(r.ok).toBe(false);
    }
  });

  test("rejects sessionId with invalid characters", () => {
    for (const id of ["", "a".repeat(65), "has space", "has/slash", "has:colon", "../../etc"]) {
      const r = OpenSessionDto.validate({ ...validBody, sessionId: id });
      expect(r.ok).toBe(false);
    }
  });

  test("rejects a malformed egress token", () => {
    for (const token of ["short", "g".repeat(64), "A".repeat(64), 123]) {
      const r = OpenSessionDto.validate({ ...validBody, token });
      expect(r.ok).toBe(false);
    }
  });

  test("rejects a malformed hubBootId", () => {
    const r = OpenSessionDto.validate({ ...validBody, hubBootId: "not-a-uuid" });
    expect(r.ok).toBe(false);
  });

  test("rejects a negative grantExpiresAt", () => {
    const r = OpenSessionDto.validate({ ...validBody, grantExpiresAt: -5 });
    expect(r.ok).toBe(false);
  });

  test("rejects missing required fields", () => {
    const { token: _t, ...noToken } = validBody;
    expect(OpenSessionDto.validate(noToken).ok).toBe(false);
  });

  test("0.9.18: accepts valid egress locale/timezone and rejects malformed ones (422, never launch_failed)", () => {
    // Valid per-session egress identity rides the open body.
    expect(
      OpenSessionDto.validate({ ...validBody, locale: "pl-PL", timezone: "Europe/Warsaw" }).ok,
    ).toBe(true);
    expect(OpenSessionDto.validate({ ...validBody, locale: "zh-Hans-CN" }).ok).toBe(true);
    expect(OpenSessionDto.validate({ ...validBody, timezone: "UTC" }).ok).toBe(true);
    expect(OpenSessionDto.validate({ ...validBody, timezone: "America/New_York" }).ok).toBe(true);
    // Absent both keeps the backward-compatible body.
    expect(OpenSessionDto.validate(validBody).ok).toBe(true);
    // Malformed values are refused HERE at the control-API boundary — a bad
    // locale/timezone must never reach camoucore and surface as launch_failed.
    for (const bad of [
      { ...validBody, locale: "" },
      { ...validBody, locale: "EN-US" },
      { ...validBody, locale: "en_US" },
      { ...validBody, locale: "../etc" },
      { ...validBody, locale: "x".repeat(36) },
      { ...validBody, locale: 42 },
      { ...validBody, timezone: "Mars/Olympus" },
      { ...validBody, timezone: "Invalid/Zone" },
      { ...validBody, timezone: "../etc" },
      { ...validBody, timezone: "" },
      { ...validBody, timezone: "x".repeat(65) },
      { ...validBody, timezone: 42 },
    ]) {
      expect(OpenSessionDto.validate(bad).ok).toBe(false);
    }
  });

  test("F04: identity-field parity with the shared @muzzle/protocol grant DTO", () => {
    // OpenSessionDto inherits the identity fields from the shared
    // EgressGrantIdentityDto — every identity shape must be accepted or
    // rejected identically by both parsers.
    for (const bad of [
      { ...validBody, sessionId: "has space" },
      { ...validBody, exclaveId: "" },
      { ...validBody, token: "short" },
      { ...validBody, grantExpiresAt: -5 },
      { ...validBody, hubBootId: "not-a-uuid" },
    ]) {
      expect(OpenSessionDto.validate(bad).ok).toBe(EgressGrantIdentityDto.validate(bad).ok);
      expect(OpenSessionDto.validate(bad).ok).toBe(false);
    }
    expect(OpenSessionDto.validate(validBody).ok).toBe(
      EgressGrantIdentityDto.validate(validBody).ok,
    );
  });

  test("F04: ingress-only grant fields stay out of the open body (unknown keys, strict)", () => {
    // The navigator IS the ingress: ingressHost/ingressPort/ingressSpkiPins/
    // allowedPorts must never ride the control-API open body — the strict
    // DTO rejects them as unknown keys, exactly like before the shared-DTO
    // migration.
    for (const extra of [
      { ingressHost: "navigator.example" },
      { ingressPort: 9444 },
      { ingressSpkiPins: ["sha256/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG="] },
      { allowedPorts: [443] },
    ]) {
      const r = OpenSessionDto.validate({ ...validBody, ...extra });
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.issues[0]?.code).toBe("unknownKey");
    }
  });
});

describe("NavigateDto", () => {
  test("accepts a valid https URL", () => {
    for (const url of [
      "https://example.com/",
      "https://example.com/path",
      "https://example.com:8443/path?q=1#frag",
      "https://sub.domain.example/page",
    ]) {
      const r = NavigateDto.validate({ url });
      expect(r.ok).toBe(true);
    }
  });

  test("rejects http (non-TLS) URLs", () => {
    const r = NavigateDto.validate({ url: "http://example.com/" });
    expect(r.ok).toBe(false);
  });

  test("rejects URLs with credentials", () => {
    const r = NavigateDto.validate({ url: "https://user:pass@example.com/" });
    expect(r.ok).toBe(false);
  });

  test("rejects URLs with whitespace", () => {
    const r = NavigateDto.validate({ url: "https://exam ple.com/" });
    expect(r.ok).toBe(false);
  });

  test("rejects non-url strings", () => {
    for (const url of ["not-a-url", "ftp://example.com", "//example.com", ""]) {
      const r = NavigateDto.validate({ url });
      expect(r.ok).toBe(false);
    }
  });

  test("rejects URLs with NUL/C0 control characters or DEL (no silent WHATWG normalization)", () => {
    // new URL() strips leading/trailing C0 controls — the DTO must refuse
    // them instead of letting malformed input normalize silently (A05).
    for (const url of [
      "https://example.com/\u0000",
      "https://example.com/\u0001",
      "https://example.com/\u001f",
      "https://example.com/\u007f",
      "https://example.com/a\u0000b",
    ]) {
      expect(NavigateDto.validate({ url }).ok).toBe(false);
    }
  });

  test("rejects IPv6 literal URLs (unsupported shape, not a credentials issue)", () => {
    expect(NavigateDto.validate({ url: "https://[2606:4700:4700::1111]/" }).ok).toBe(false);
    expect(NavigateDto.validate({ url: "https://[::ffff:127.0.0.1]/" }).ok).toBe(false);
  });
});

describe("ActDto (shared @muzzle/protocol/browser-dto contract)", () => {
  test("accepts each whitelisted action with its required companions", () => {
    // The companion rule is enforced at the DTO (shared contract): click
    // needs ref, fill/type need ref+text, press needs ref+key.
    expect(ActDto.validate({ action: "click", ref: "e1" }).ok).toBe(true);
    expect(ActDto.validate({ action: "fill", ref: "e1", text: "a" }).ok).toBe(true);
    expect(ActDto.validate({ action: "type", ref: "e1", text: "a" }).ok).toBe(true);
    expect(ActDto.validate({ action: "press", ref: "e1", key: "Enter" }).ok).toBe(true);
    expect(ActDto.validate({ action: "click_at", x: 1, y: 2 }).ok).toBe(true);
  });

  test("requires ref for all four ref actions", () => {
    for (const action of ["click", "fill", "type", "press"]) {
      const r = ActDto.validate({ action });
      expect(r.ok).toBe(false);
    }
  });

  test("requires text for fill/type and key for press (422, not a late runtime error)", () => {
    // The shared companion rule runs in the DTO now — the navigator used to
    // accept these bodies and fail later at runtime in sessions.ts act().
    expect(ActDto.validate({ action: "fill", ref: "e1" }).ok).toBe(false);
    expect(ActDto.validate({ action: "type", ref: "e1" }).ok).toBe(false);
    expect(ActDto.validate({ action: "press", ref: "e1" }).ok).toBe(false);
    // click carries no required text/key companion.
    expect(ActDto.validate({ action: "click", ref: "e1" }).ok).toBe(true);
  });

  test("rejects non-whitelisted actions", () => {
    for (const action of ["evaluate", "goto", "screenshot", "", "CLICK"]) {
      const r = ActDto.validate({ action });
      expect(r.ok).toBe(false);
    }
  });

  test("accepts a valid aria ref", () => {
    const r = ActDto.validate({ action: "click", ref: "e12" });
    expect(r.ok).toBe(true);
  });

  test("accepts a frame-qualified aria ref (iframe content, e.g. Turnstile)", () => {
    // The body aria snapshot pierces iframe documents; Playwright qualifies
    // refs inside frame N as fNeM. Challenge widgets live in cross-origin
    // iframes, so these refs must validate at every layer.
    for (const ref of ["f1e2", "f12e345", "f0e1"]) {
      const r = ActDto.validate({ action: "click", ref });
      expect(r.ok).toBe(true);
    }
    const fill = FillSecretDto.validate({
      expectedHost: "login.example.com",
      ref: "f1e2",
      field: "username",
      username: "x",
    });
    expect(fill.ok).toBe(true);
  });

  test("rejects malformed refs", () => {
    for (const ref of [
      "e",
      "e0x",
      "ref12",
      "e-1",
      "E12",
      "e 12",
      "f1e",
      "fe2",
      "f1xe2",
      "f1e2e3",
      "e2f1",
      "f-1e2",
      "F1e2",
    ]) {
      const r = ActDto.validate({ action: "click", ref });
      expect(r.ok).toBe(false);
    }
  });

  test("enforces text max length 4096", () => {
    const ok = ActDto.validate({ action: "fill", ref: "e1", text: "a".repeat(4096) });
    expect(ok.ok).toBe(true);
    const tooLong = ActDto.validate({ action: "fill", ref: "e1", text: "a".repeat(4097) });
    expect(tooLong.ok).toBe(false);
  });

  test("enforces key max length 64", () => {
    const ok = ActDto.validate({ action: "press", ref: "e1", key: "a".repeat(64) });
    expect(ok.ok).toBe(true);
    const tooLong = ActDto.validate({ action: "press", ref: "e1", key: "a".repeat(65) });
    expect(tooLong.ok).toBe(false);
  });

  test("accepts click_at with integer viewport coordinates", () => {
    const r = ActDto.validate({ action: "click_at", x: 350, y: 175 });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value).toEqual({ action: "click_at", x: 350, y: 175 });
    }
    // Boundary values: 0 and the MAX_CLICK_COORD cap are accepted.
    expect(ActDto.validate({ action: "click_at", x: 0, y: 0 }).ok).toBe(true);
    expect(ActDto.validate({ action: "click_at", x: 100_000, y: 100_000 }).ok).toBe(true);
  });

  test("click_at rejects negative, float, string, over-cap and missing coordinates", () => {
    const bad = [
      { x: -1, y: 10 },
      { x: 10, y: -1 },
      { x: 1.5, y: 10 },
      { x: 10, y: 2.5 },
      { x: "10", y: 10 },
      { x: 10, y: "10" },
      { x: null, y: 10 },
      { x: 100_001, y: 10 },
      { x: 10, y: 100_001 },
      { x: 10 }, // y missing
      { y: 10 }, // x missing
      {}, // both missing
    ];
    for (const body of bad) {
      expect(ActDto.validate({ action: "click_at", ...body }).ok).toBe(false);
    }
  });

  test("click_at rejects ref/text/key companions and unknown keys", () => {
    for (const extra of [{ ref: "e1" }, { text: "a" }, { key: "Enter" }, { extra: "rejected" }]) {
      expect(ActDto.validate({ action: "click_at", x: 1, y: 2, ...extra }).ok).toBe(false);
    }
  });

  test("ref actions reject x/y companions (unknown keys before click_at existed)", () => {
    expect(ActDto.validate({ action: "click", ref: "e1", x: 1, y: 2 }).ok).toBe(false);
    expect(ActDto.validate({ action: "click", ref: "e1", x: 1 }).ok).toBe(false);
    expect(ActDto.validate({ action: "fill", ref: "e1", text: "a", y: 2 }).ok).toBe(false);
    expect(ActDto.validate({ action: "press", ref: "e1", key: "Enter", x: 1 }).ok).toBe(false);
  });

  test("click_at coordinates must be integers even when huge", () => {
    // A float beyond the cap must fail on IsInt/Min/Max, not crash the DTO.
    expect(ActDto.validate({ action: "click_at", x: 1e21, y: 0 }).ok).toBe(false);
    expect(ActDto.validate({ action: "click_at", x: Number.NaN, y: 0 }).ok).toBe(false);
  });
});

describe("FillSecretDto", () => {
  const base = { expectedHost: "login.example.com" };

  test("accepts a minimal fill body (expectedHost only)", () => {
    const r = FillSecretDto.validate(base);
    expect(r.ok).toBe(true);
  });

  test("accepts username and/or password", () => {
    const r = FillSecretDto.validate({ ...base, username: "alice", password: "s3cret" });
    expect(r.ok).toBe(true);
  });

  test("accepts ref+field targeting", () => {
    const r = FillSecretDto.validate({ ...base, ref: "e3", field: "password", password: "x" });
    expect(r.ok).toBe(true);
  });

  test("requires expectedHost — rejects when absent", () => {
    const r = FillSecretDto.validate({ username: "alice" });
    expect(r.ok).toBe(false);
  });

  test("rejects expectedHost with uppercase or invalid chars", () => {
    for (const host of ["Login.Example.COM", "host_name", "host:8443", "ho st", ""]) {
      const r = FillSecretDto.validate({ expectedHost: host });
      expect(r.ok).toBe(false);
    }
  });

  test("accepts expectedHost with dots and dashes (valid hostname chars)", () => {
    for (const host of ["login.example.com", "my-host.example", "a.b.c.d"]) {
      const r = FillSecretDto.validate({ expectedHost: host });
      expect(r.ok).toBe(true);
    }
  });

  test("rejects field values outside the enum", () => {
    const r = FillSecretDto.validate({ ...base, field: "totp" });
    expect(r.ok).toBe(false);
  });

  test("enforces username/password max length 1024", () => {
    const ok = FillSecretDto.validate({ ...base, password: "a".repeat(1024) });
    expect(ok.ok).toBe(true);
    const tooLong = FillSecretDto.validate({ ...base, password: "a".repeat(1025) });
    expect(tooLong.ok).toBe(false);
  });

  test("enforces expectedHost max length 255", () => {
    const ok = FillSecretDto.validate({ expectedHost: "a".repeat(255) });
    expect(ok.ok).toBe(true);
    const tooLong = FillSecretDto.validate({ expectedHost: "a".repeat(256) });
    expect(tooLong.ok).toBe(false);
  });

  test("SSOT P0 F02: rejects unknown keys (e.g. fiel typo instead of field)", () => {
    const r = FillSecretDto.validate({ ...base, ref: "e3", fiel: "password", password: "x" });
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.issues[0]?.code).toBe("unknownKey");
      expect(r.issues[0]?.message).toContain("fiel");
    }
  });

  test("SSOT P0 F02: rejects unknown keys on OpenSessionDto", () => {
    const r = OpenSessionDto.validate({
      sessionId: "s1",
      exclaveId: "e1",
      token: "a".repeat(64),
      grantExpiresAt: 0,
      hubBootId: "00000000-0000-0000-0000-000000000000",
      extra: "rejected",
    });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.code).toBe("unknownKey");
  });

  test("SSOT P0 F02: rejects unknown keys on ActDto", () => {
    const r = ActDto.validate({ action: "click", ref: "e1", extra: "rejected" });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.issues[0]?.code).toBe("unknownKey");
  });
});

describe("SessionPathDto", () => {
  test("accepts a valid session id path segment", () => {
    const r = SessionPathDto.validate({ sessionId: "bs_abc-123.xyz" });
    expect(r.ok).toBe(true);
  });

  test("rejects path traversal in the session id segment", () => {
    // The session id is used as a Map key and URL path segment, not a file
    // path. The regex rejects `/` (the actual traversal vector) and enforces
    // the length cap. Dots are allowed (session ids like "bs_abc.def" are
    // valid) — ".." alone is harmless as a Map key.
    for (const id of ["../etc", "a/b", "a".repeat(65), ""]) {
      const r = SessionPathDto.validate({ sessionId: id });
      expect(r.ok).toBe(false);
    }
  });

  test("accepts session ids with dots, dashes, underscores", () => {
    for (const id of ["bs_abc-123", "session.with.dots", "a_b-c.d"]) {
      const r = SessionPathDto.validate({ sessionId: id });
      expect(r.ok).toBe(true);
    }
  });
});

describe("EmptyBodyDto", () => {
  test("accepts an empty object", () => {
    const r = EmptyBodyDto.validate({});
    expect(r.ok).toBe(true);
  });

  test("rejects non-object bodies", () => {
    expect(EmptyBodyDto.validate(null).ok).toBe(false);
    expect(EmptyBodyDto.validate("string").ok).toBe(false);
    expect(EmptyBodyDto.validate(42).ok).toBe(false);
    expect(EmptyBodyDto.validate([1, 2]).ok).toBe(false);
  });

  test("rejects unknown keys (STRICT)", () => {
    expect(EmptyBodyDto.validate({ extra: 1 }).ok).toBe(false);
  });
});

describe("ActDto SpeedUp Phase 2 fields (batched actions[] and includeSnapshot)", () => {
  test("accepts a batched actions[] body (mutually exclusive with single-action fields)", () => {
    const r = ActDto.validate({
      actions: [
        { action: "fill", ref: "e1", text: "alice" },
        { action: "press", ref: "e1", key: "Enter" },
      ],
      includeSnapshot: true,
    });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.action).toBeUndefined();
      expect(r.value.actions?.length).toBe(2);
      expect(r.value.includeSnapshot).toBe(true);
    }
  });

  test("rejects a body mixing action and actions[] (422 at the DTO)", () => {
    expect(
      ActDto.validate({ action: "click", ref: "e1", actions: [{ action: "click", ref: "e2" }] }).ok,
    ).toBe(false);
    expect(ActDto.validate({ actions: [{ action: "click", ref: "e1" }], ref: "e9" }).ok).toBe(
      false,
    );
    expect(ActDto.validate({ actions: [] }).ok).toBe(false);
    expect(ActDto.validate({}).ok).toBe(false);
  });

  test("rejects a batch item that violates the companion rule (422 at the DTO)", () => {
    expect(ActDto.validate({ actions: [{ action: "fill", ref: "e1" }] }).ok).toBe(false);
    expect(ActDto.validate({ actions: [{ action: "evaluate", ref: "e1" }] }).ok).toBe(false);
  });

  test("rejects a non-boolean includeSnapshot", () => {
    expect(ActDto.validate({ action: "click", ref: "e1", includeSnapshot: "yes" }).ok).toBe(false);
  });
});

describe("NavigateDto SpeedUp Phase 2 fields (waitUntil and includeSnapshot)", () => {
  test("accepts the url alone (backward-compatible default)", () => {
    const r = NavigateDto.validate({ url: "https://example.com/" });
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.waitUntil).toBeUndefined();
      expect(r.value.includeSnapshot).toBeUndefined();
    }
  });

  test("accepts waitUntil load/domcontentloaded and includeSnapshot", () => {
    expect(
      NavigateDto.validate({ url: "https://example.com/", waitUntil: "domcontentloaded" }).ok,
    ).toBe(true);
    expect(NavigateDto.validate({ url: "https://example.com/", includeSnapshot: true }).ok).toBe(
      true,
    );
  });

  test("rejects networkidle and non-boolean includeSnapshot (422 at the DTO)", () => {
    expect(NavigateDto.validate({ url: "https://example.com/", waitUntil: "networkidle" }).ok).toBe(
      false,
    );
    expect(NavigateDto.validate({ url: "https://example.com/", includeSnapshot: 1 }).ok).toBe(
      false,
    );
  });
});

describe("SnapshotDto (0.9.2 shared browser_snapshot fields)", () => {
  test("accepts an empty body (backward-compatible full default)", () => {
    const r = SnapshotDto.validate({});
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.mode).toBeUndefined();
      expect(r.value.maxDepth).toBeUndefined();
    }
  });

  test("accepts every whitelisted mode and a bounded maxDepth", () => {
    for (const mode of ["full", "compact", "interactive"] as const) {
      expect(SnapshotDto.validate({ mode }).ok).toBe(true);
    }
    expect(SnapshotDto.validate({ mode: "compact", maxDepth: 1 }).ok).toBe(true);
    expect(SnapshotDto.validate({ mode: "interactive", maxDepth: 32 }).ok).toBe(true);
  });

  test("rejects a non-whitelisted mode, out-of-range maxDepth and unknown keys", () => {
    expect(SnapshotDto.validate({ mode: "minimal" }).ok).toBe(false);
    expect(SnapshotDto.validate({ maxDepth: 0 }).ok).toBe(false);
    expect(SnapshotDto.validate({ maxDepth: 33 }).ok).toBe(false);
    expect(SnapshotDto.validate({ maxDepth: 1.5 }).ok).toBe(false);
    expect(SnapshotDto.validate({ selector: ".foo" }).ok).toBe(false);
    expect(SnapshotDto.validate({ mode: "full", bogus: 1 }).ok).toBe(false);
  });
});

describe("NavigateDto/ActDto snapshotMode companion rule (0.9.2, relaxed 0.9.7)", () => {
  test("navigate accepts snapshotMode with includeSnapshot true or omitted", () => {
    expect(
      NavigateDto.validate({
        url: "https://example.com/",
        includeSnapshot: true,
        snapshotMode: "interactive",
      }).ok,
    ).toBe(true);
    // 0.9.7: the mode implies the snapshot — omitted includeSnapshot is
    // accepted (every surface normalizes it to true).
    expect(NavigateDto.validate({ url: "https://example.com/", snapshotMode: "compact" }).ok).toBe(
      true,
    );
    // An explicit includeSnapshot: false with the mode stays contradictory.
    expect(
      NavigateDto.validate({
        url: "https://example.com/",
        includeSnapshot: false,
        snapshotMode: "compact",
      }).ok,
    ).toBe(false);
    expect(
      NavigateDto.validate({
        url: "https://example.com/",
        includeSnapshot: true,
        snapshotMode: "minimal",
      }).ok,
    ).toBe(false);
  });

  test("act accepts snapshotMode with includeSnapshot true or omitted (single and batch)", () => {
    expect(
      ActDto.validate({
        action: "click",
        ref: "e1",
        includeSnapshot: true,
        snapshotMode: "compact",
      }).ok,
    ).toBe(true);
    expect(
      ActDto.validate({
        actions: [{ action: "click", ref: "e1" }],
        includeSnapshot: true,
        snapshotMode: "interactive",
      }).ok,
    ).toBe(true);
    // 0.9.7: omitted includeSnapshot is accepted in both modes.
    expect(ActDto.validate({ action: "click", ref: "e1", snapshotMode: "full" }).ok).toBe(true);
    expect(
      ActDto.validate({ actions: [{ action: "click", ref: "e1" }], snapshotMode: "full" }).ok,
    ).toBe(true);
    // An explicit includeSnapshot: false with the mode stays rejected.
    expect(
      ActDto.validate({
        action: "click",
        ref: "e1",
        includeSnapshot: false,
        snapshotMode: "full",
      }).ok,
    ).toBe(false);
  });
});

describe("ActDto drag cases (0.9.19 shared browser_act contract)", () => {
  test("accepts all four endpoint combinations", () => {
    expect(ActDto.validate({ action: "drag", from: { ref: "e1" }, to: { ref: "e2" } }).ok).toBe(
      true,
    );
    expect(
      ActDto.validate({ action: "drag", from: { ref: "e1" }, to: { x: 700, y: 500 } }).ok,
    ).toBe(true);
    expect(
      ActDto.validate({ action: "drag", from: { x: 100, y: 100 }, to: { ref: "e2" } }).ok,
    ).toBe(true);
    expect(
      ActDto.validate({
        action: "drag",
        from: { x: 100, y: 100 },
        to: { x: 700, y: 500 },
        steps: 3,
      }).ok,
    ).toBe(true);
    // Frame-qualified refs are allowed in endpoints.
    expect(ActDto.validate({ action: "drag", from: { ref: "f1e2" }, to: { ref: "e3" } }).ok).toBe(
      true,
    );
  });

  test("requires from and to for drag", () => {
    expect(ActDto.validate({ action: "drag", from: { ref: "e1" } }).ok).toBe(false);
    expect(ActDto.validate({ action: "drag", to: { ref: "e2" } }).ok).toBe(false);
    expect(ActDto.validate({ action: "drag" }).ok).toBe(false);
  });

  test("an endpoint takes exactly one of ref or x+y", () => {
    // Both ref and coordinates in one endpoint.
    expect(
      ActDto.validate({
        action: "drag",
        from: { ref: "e1", x: 1, y: 2 },
        to: { ref: "e2" },
      }).ok,
    ).toBe(false);
    // Neither.
    expect(ActDto.validate({ action: "drag", from: {}, to: { ref: "e2" } }).ok).toBe(false);
    // Only x without y.
    expect(ActDto.validate({ action: "drag", from: { x: 1 }, to: { ref: "e2" } }).ok).toBe(false);
    // Unknown key inside an endpoint (STRICT nested DTO).
    expect(
      ActDto.validate({
        action: "drag",
        from: { ref: "e1", button: "left" },
        to: { ref: "e2" },
      }).ok,
    ).toBe(false);
    // Bad ref shape / non-integer / out-of-cap coordinates.
    expect(ActDto.validate({ action: "drag", from: { ref: "nope" }, to: { ref: "e2" } }).ok).toBe(
      false,
    );
    expect(ActDto.validate({ action: "drag", from: { x: 1.5, y: 2 }, to: { ref: "e2" } }).ok).toBe(
      false,
    );
    expect(
      ActDto.validate({ action: "drag", from: { x: 100_001, y: 2 }, to: { ref: "e2" } }).ok,
    ).toBe(false);
    expect(ActDto.validate({ action: "drag", from: { x: -1, y: 2 }, to: { ref: "e2" } }).ok).toBe(
      false,
    );
  });

  test("steps is an integer 1..64 and drag-only", () => {
    expect(
      ActDto.validate({
        action: "drag",
        from: { ref: "e1" },
        to: { ref: "e2" },
        steps: 1,
      }).ok,
    ).toBe(true);
    expect(
      ActDto.validate({
        action: "drag",
        from: { ref: "e1" },
        to: { ref: "e2" },
        steps: 64,
      }).ok,
    ).toBe(true);
    for (const steps of [0, 65, 1.5, "8"]) {
      expect(
        ActDto.validate({ action: "drag", from: { ref: "e1" }, to: { ref: "e2" }, steps }).ok,
      ).toBe(false);
    }
    // Forbidden for every other action.
    expect(ActDto.validate({ action: "click", ref: "e1", steps: 8 }).ok).toBe(false);
    expect(ActDto.validate({ action: "click_at", x: 1, y: 2, steps: 8 }).ok).toBe(false);
  });

  test("from/to are forbidden for every non-drag action", () => {
    expect(ActDto.validate({ action: "click", ref: "e1", from: { ref: "e2" } }).ok).toBe(false);
    expect(ActDto.validate({ action: "click", ref: "e1", to: { x: 1, y: 2 } }).ok).toBe(false);
    expect(
      ActDto.validate({
        action: "fill",
        ref: "e1",
        text: "a",
        from: { x: 1, y: 2 },
        to: { x: 3, y: 4 },
      }).ok,
    ).toBe(false);
  });

  test("drag forbids the top-level single-action fields", () => {
    for (const extra of [{ ref: "e1" }, { text: "a" }, { key: "Enter" }, { x: 1 }, { y: 2 }]) {
      expect(
        ActDto.validate({
          action: "drag",
          from: { ref: "e1" },
          to: { ref: "e2" },
          ...extra,
        }).ok,
      ).toBe(false);
    }
  });

  test("actions[] stays mutually exclusive with from/to/steps", () => {
    expect(
      ActDto.validate({
        actions: [{ action: "drag", from: { ref: "e1" }, to: { ref: "e2" } }],
        from: { ref: "e1" },
      }).ok,
    ).toBe(false);
    expect(
      ActDto.validate({
        actions: [{ action: "click", ref: "e1" }],
        steps: 8,
      }).ok,
    ).toBe(false);
    // A drag item inside a batch is valid.
    expect(
      ActDto.validate({
        actions: [{ action: "drag", from: { ref: "e1" }, to: { x: 5, y: 5 } }],
      }).ok,
    ).toBe(true);
    // A batch item missing its endpoints is rejected.
    expect(ActDto.validate({ actions: [{ action: "drag", from: { ref: "e1" } }] }).ok).toBe(false);
  });
});

describe("ReloadDto (0.9.19 shared browser_reload contract)", () => {
  test("accepts an empty body and the optional fields", () => {
    expect(ReloadDto.validate({}).ok).toBe(true);
    expect(ReloadDto.validate({ waitUntil: "load" }).ok).toBe(true);
    expect(ReloadDto.validate({ waitUntil: "domcontentloaded" }).ok).toBe(true);
    expect(ReloadDto.validate({ includeSnapshot: true }).ok).toBe(true);
    expect(ReloadDto.validate({ includeScreenshot: true }).ok).toBe(true);
    expect(ReloadDto.validate({ includeSnapshot: true, snapshotMode: "compact" }).ok).toBe(true);
    // 0.9.7: the mode implies the snapshot when includeSnapshot is omitted.
    expect(ReloadDto.validate({ snapshotMode: "interactive" }).ok).toBe(true);
  });

  test("rejects url and any other unknown key (STRICT)", () => {
    expect(ReloadDto.validate({ url: "https://example.com/" }).ok).toBe(false);
    expect(ReloadDto.validate({ bogus: 1 }).ok).toBe(false);
    expect(ReloadDto.validate({ timeoutMs: 5000 }).ok).toBe(false);
  });

  test("rejects invalid field values", () => {
    expect(ReloadDto.validate({ waitUntil: "networkidle" }).ok).toBe(false);
    expect(ReloadDto.validate({ includeSnapshot: "yes" }).ok).toBe(false);
    expect(ReloadDto.validate({ includeScreenshot: 1 }).ok).toBe(false);
    expect(ReloadDto.validate({ snapshotMode: "minimal" }).ok).toBe(false);
    // The snapshotMode companion rule matches navigate: an explicit
    // includeSnapshot: false with the mode is contradictory.
    expect(ReloadDto.validate({ includeSnapshot: false, snapshotMode: "compact" }).ok).toBe(false);
  });
});
