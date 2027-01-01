import { describe, expect, test } from "bun:test";
import {
  BROWSER_CHALLENGE_KINDS,
  BROWSER_FILL_STATUSES,
  BROWSER_PROFILE_STATUSES,
  NAVIGATOR_ERROR_CODES,
} from "@muzzle/protocol/browser-dto";
import {
  BROWSER_ERROR_MESSAGES,
  BrowserServiceError,
  lookupNavigatorHubCode,
  NAVIGATOR_ERROR_CODE_MAP,
} from "../src/features/browser/error-catalog";
import { NavigatorError } from "../src/features/browser/navigator-client";
import {
  isNavigatorChallengeState,
  NavigatorFillSecretAnswerDto,
  NavigatorOpenAnswerDto,
} from "../src/features/browser/navigator-dto";
import { CODE_MESSAGES } from "../src/features/browser/ops";
import { asBrowserServiceError } from "../src/features/browser/service";

/**
 * Browser vocabulary contract tests (0.10.13 ticket 37: SSOT-08, SSOT-09).
 *
 * SSOT-08: the message catalog (BROWSER_ERROR_MESSAGES) is the one error-code
 * table — the ops codes (CODE_MESSAGES) and the service codes derive from
 * its keys, and the navigator-to-Hub mapping (NAVIGATOR_ERROR_CODE_MAP) is
 * the single table both layers read. The tests pin the derivations at
 * runtime and drive asBrowserServiceError over every mapping entry, so a
 * documented code can never silently flatten to navigator_error.
 *
 * SSOT-09: the fill-status, challenge-kind and profile-status vocabularies
 * are the shared protocol lists; the server DTOs and guards accept exactly
 * those values.
 */

describe("browser error-code vocabulary (SSOT-08)", () => {
  test("the ops code table is exactly the message catalog (both directions)", () => {
    expect(Object.keys(CODE_MESSAGES).sort()).toEqual(Object.keys(BROWSER_ERROR_MESSAGES).sort());
  });

  test("every navigator-mapped Hub code belongs to the catalog", () => {
    for (const [navigatorCode, hubCode] of Object.entries(NAVIGATOR_ERROR_CODE_MAP)) {
      expect(Object.keys(BROWSER_ERROR_MESSAGES)).toContain(hubCode);
      expect(typeof navigatorCode).toBe("string");
    }
  });

  test("the mapping table is exhaustive over the protocol vocabulary (both directions)", () => {
    // CR22-01: NAVIGATOR_ERROR_CODE_MAP is typed Record<NavigatorErrorCode, ...>
    // so this holds at compile time; the runtime check pins it against drift.
    // Sorted-array equality proves both directions: every protocol vocabulary
    // code is classified in the map, and every map key is a vocabulary member.
    const mapKeys = Object.keys(NAVIGATOR_ERROR_CODE_MAP).sort();
    const vocab = [...NAVIGATOR_ERROR_CODES].sort();
    expect(mapKeys).toEqual(vocab);
  });

  test("the previously unmapped session/grant codes are explicitly classified", () => {
    // CR22-01: these navigator codes had no NAVIGATOR_ERROR_CODE_MAP entry and
    // silently flattened to navigator_error; they now keep that behavior via an
    // explicit entry so a future Hub code requires a conscious decision.
    for (const code of [
      "profile_flush_timeout",
      "grant_expired",
      "ingress_not_configured",
    ] as const) {
      expect(NAVIGATOR_ERROR_CODE_MAP[code]).toBe("navigator_error");
      const mapped = asBrowserServiceError(new NavigatorError("raw", 500, code));
      expect(mapped.code).toBe("navigator_error");
    }
  });

  test("the previously unrepresentable codes are catalog members", () => {
    // The pre-0.10.13 service union omitted these catalog codes; they could
    // only flatten to navigator_error.
    for (const code of [
      "screenshot_too_large",
      "artifact_too_large",
      "screenshot_blocked_sensitive",
      "screenshot_unmaskable",
      "download_unsupported",
    ]) {
      expect(Object.keys(BROWSER_ERROR_MESSAGES)).toContain(code);
    }
  });

  test("asBrowserServiceError maps every table entry to its Hub code and catalog text", () => {
    for (const [navigatorCode, hubCode] of Object.entries(NAVIGATOR_ERROR_CODE_MAP)) {
      const mapped = asBrowserServiceError(
        new NavigatorError("raw navigator text", 500, navigatorCode),
      );
      expect(mapped).toBeInstanceOf(BrowserServiceError);
      expect(mapped.code).toBe(hubCode);
      // Hub-controlled text from the single owned catalog — never the raw
      // navigator string.
      expect(mapped.message).toBe(
        BROWSER_ERROR_MESSAGES[hubCode as keyof typeof BROWSER_ERROR_MESSAGES],
      );
    }
  });

  test("the previously flattened screenshot codes keep their structured meaning", () => {
    for (const code of [
      "screenshot_too_large",
      "artifact_too_large",
      "screenshot_blocked_sensitive",
      "screenshot_unmaskable",
    ]) {
      const mapped = asBrowserServiceError(new NavigatorError("raw", 500, code));
      expect(mapped.code as string).toBe(code);
      expect(mapped.code).not.toBe("navigator_error");
    }
  });

  test("shortcut_blocked (HITP PR 2 operator-input refusal) is classified with its own catalog text", () => {
    // The navigator's operator-input endpoint answers 422 shortcut_blocked
    // when the shared input gate refuses a browser-chrome combo; the Hub
    // mapping keeps that structured meaning (never flattens to
    // navigator_error) and answers the single owned catalog text.
    expect(NAVIGATOR_ERROR_CODES).toContain("shortcut_blocked");
    expect(NAVIGATOR_ERROR_CODE_MAP.shortcut_blocked).toBe("shortcut_blocked");
    expect(Object.keys(BROWSER_ERROR_MESSAGES)).toContain("shortcut_blocked");
    const mapped = asBrowserServiceError(new NavigatorError("raw", 422, "shortcut_blocked"));
    expect(mapped.code).toBe("shortcut_blocked");
    expect(mapped.message).toBe(BROWSER_ERROR_MESSAGES.shortcut_blocked);
    expect(mapped.message).not.toContain("raw");
  });

  test("unmapped navigator codes and foreign errors fail closed to navigator_error", () => {
    expect(asBrowserServiceError(new NavigatorError("raw", 500, "some_unknown_code")).code).toBe(
      "navigator_error",
    );
    expect(asBrowserServiceError(new Error("boom")).code).toBe("navigator_error");
    expect(asBrowserServiceError("nope").code).toBe("navigator_error");
  });

  test("inherited-property names fail closed instead of returning prototype values (CR22-01 follow-up)", () => {
    // The wire supplies arbitrary record.error strings; a plain object index
    // returns Object.prototype members for these names instead of undefined,
    // which produced an object-valued code and an empty message rather than
    // failing closed to navigator_error.
    for (const code of ["__proto__", "constructor", "toString", "hasOwnProperty", "valueOf"]) {
      expect(lookupNavigatorHubCode(code)).toBeUndefined();
      const mapped = asBrowserServiceError(new NavigatorError("raw", 500, code));
      expect(mapped.code).toBe("navigator_error");
      expect(mapped.message).toBe(BROWSER_ERROR_MESSAGES.navigator_error);
    }
    // Ordinary Hub-side transport codes keep failing closed too.
    for (const code of ["aborted", "http_500", "insecure_transport"]) {
      expect(lookupNavigatorHubCode(code)).toBeUndefined();
      expect(asBrowserServiceError(new NavigatorError("raw", 500, code)).code).toBe(
        "navigator_error",
      );
    }
    // Vocabulary members still resolve to their mapped Hub codes.
    expect(lookupNavigatorHubCode("timeout")).toBe("navigator_timeout");
    expect(lookupNavigatorHubCode("unknown_session")).toBe("session_not_found");
  });

  test("a BrowserServiceError passes through untouched", () => {
    const original = new BrowserServiceError("profile_io", "contextual text");
    expect(asBrowserServiceError(original)).toBe(original);
  });

  test("the service error type represents every catalog code", () => {
    // Compile-time membership is derived (BrowserServiceErrorCode = catalog
    // keys); this runtime check constructs one error per catalog code.
    for (const code of Object.keys(BROWSER_ERROR_MESSAGES)) {
      const error = new BrowserServiceError(
        code as keyof typeof BROWSER_ERROR_MESSAGES,
        BROWSER_ERROR_MESSAGES[code as keyof typeof BROWSER_ERROR_MESSAGES],
      );
      expect(error.code as string).toBe(code);
    }
  });
});

describe("browser result vocabularies (SSOT-09)", () => {
  test("the fill-status DTO accepts exactly the shared list", () => {
    for (const status of BROWSER_FILL_STATUSES) {
      const parsed = NavigatorFillSecretAnswerDto.validate({ ok: true, filled: [], status });
      expect(parsed.ok).toBe(true);
    }
    expect(
      NavigatorFillSecretAnswerDto.validate({ ok: true, filled: [], status: "bogus" }).ok,
    ).toBe(false);
  });

  test("the open-answer DTO accepts exactly the shared profile statuses", () => {
    for (const profileStatus of BROWSER_PROFILE_STATUSES) {
      const parsed = NavigatorOpenAnswerDto.validate({ ok: true, sessionId: "s1", profileStatus });
      expect(parsed.ok).toBe(true);
    }
    expect(
      NavigatorOpenAnswerDto.validate({ ok: true, sessionId: "s1", profileStatus: "bogus" }).ok,
    ).toBe(false);
    // Absent stays valid (version skew).
    expect(NavigatorOpenAnswerDto.validate({ ok: true, sessionId: "s1" }).ok).toBe(true);
  });

  test("the challenge-state guard accepts exactly the shared kinds plus null", () => {
    for (const kind of BROWSER_CHALLENGE_KINDS) {
      expect(isNavigatorChallengeState({ detected: true, kind })).toBe(true);
    }
    // null is the UNVERIFIABLE state, not a kind.
    expect(isNavigatorChallengeState({ detected: true, kind: null })).toBe(true);
    expect(isNavigatorChallengeState({ detected: false, kind: null })).toBe(true);
    expect(isNavigatorChallengeState({ detected: true, kind: "bogus" })).toBe(false);
    expect(isNavigatorChallengeState({ detected: "yes", kind: null })).toBe(false);
    expect(isNavigatorChallengeState(null)).toBe(false);
  });
});
