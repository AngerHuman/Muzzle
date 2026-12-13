import { describe, expect, test } from "bun:test";
import { exclave, posture, sudoState } from "../../test/fixtures";
import type { ExclaveRecord, ExclaveSudoState, SecretDraft } from "./types";
import {
  canPostureElevate,
  deriveExclavePresence,
  draftToCreateBody,
  draftToPatchBody,
  isExclaveRecord,
  isExclaveSudoState,
  isSecretRecord,
  isSudoRequestsResponse,
  LEGACY_SUDO,
  requiredFieldsFor,
  SUDO_MAX_ALLOWED_BIN_LENGTH,
  SUDO_MAX_ALLOWED_BINS,
  SUDO_REQUEST_STATUSES,
} from "./types";

function draft(overrides: Partial<SecretDraft> = {}): SecretDraft {
  return {
    key: "media_key",
    type: "text",
    fields: { value: "sk-proj-abc" },
    initialFields: {},
    uris: "",
    uriMatches: {},
    modes: { plain: false, inject: true, rest: true },
    allowedDomains: [],
    allowedBins: ["curl"],
    note: "http://192.0.2.10:8096",
    ...overrides,
  };
}

describe("draftToCreateBody", () => {
  test("maps fields to data and carries note/scopes", () => {
    const body = draftToCreateBody(draft());
    expect(body).toEqual({
      key: "media_key",
      type: "text",
      data: { value: "sk-proj-abc" },
      modes: { plain: false, inject: true, rest: true },
      allowedDomains: [],
      allowedBins: ["curl"],
      note: "http://192.0.2.10:8096",
    });
  });

  test("login draft parses URIs one per line and keeps stored match", () => {
    const body = draftToCreateBody(
      draft({
        type: "login",
        fields: { username: "alice", password: "pw" },
        uris: "https://a.example.com\n https://b.example.com ",
        uriMatches: { "https://a.example.com": "exact" },
      }),
    );
    expect(body.data.uris).toEqual([
      { uri: "https://a.example.com", match: "exact" },
      { uri: "https://b.example.com", match: "default" },
    ]);
  });
});

describe("draftToPatchBody", () => {
  test("empty field with a stored initial value is sent as null (delete)", () => {
    const body = draftToPatchBody(
      draft({ fields: { value: "" }, initialFields: { value: "sk-proj-abc" } }),
    );
    expect(body.data).toEqual({ value: null });
  });

  test("untouched fields are not sent at all", () => {
    const body = draftToPatchBody(draft({ fields: { value: "" }, initialFields: {} }));
    expect(body.data).toBeUndefined();
    expect("data" in body).toBe(false);
  });

  test("login patch always sends uris (empty array clears them)", () => {
    const body = draftToPatchBody(
      draft({ type: "login", fields: {}, initialFields: {}, uris: "" }),
    );
    expect(body.data).toEqual({ uris: [] });
  });
});

describe("requiredFieldsFor", () => {
  test("text requires value, login requires password", () => {
    expect(requiredFieldsFor("text")).toEqual(["value"]);
    expect(requiredFieldsFor("login")).toEqual(["password"]);
  });
});

describe("more draft mappings", () => {
  test("note-type secret create carries its value", () => {
    const body = draftToCreateBody(draft({ type: "note", fields: { value: "remember this" } }));
    expect(body.data).toEqual({ value: "remember this" });
    expect(body.type).toBe("note");
  });

  test("card create maps all card fields", () => {
    const body = draftToCreateBody(
      draft({ type: "card", fields: { number: "4242", brand: "visa", code: "123" } }),
    );
    expect(body.data).toEqual({ number: "4242", brand: "visa", code: "123" });
  });

  test("empty optional field is omitted on create (not sent as null)", () => {
    const body = draftToCreateBody(
      draft({ type: "login", fields: { password: "pw", username: "" }, initialFields: {} }),
    );
    expect(body.data).toEqual({ password: "pw" });
  });

  test("URI containing a comma survives (only newlines split)", () => {
    const body = draftToCreateBody(
      draft({ type: "login", fields: { password: "pw" }, uris: "https://a.example.com/x,y" }),
    );
    expect(body.data.uris).toEqual([{ uri: "https://a.example.com/x,y", match: "default" }]);
  });
});

describe("build target helpers", () => {
  test("getTargetLabel / isBuildTarget", async () => {
    const { getTargetLabel, isBuildTarget } = await import("./types");
    expect(getTargetLabel("bun-linux-x64")).toBe("Linux x64");
    expect(getTargetLabel("nope")).toBe("nope");
    expect(isBuildTarget("bun-darwin-arm64")).toBe(true);
    expect(isBuildTarget("nope")).toBe(false);
  });
});

describe("deriveExclavePresence", () => {
  const base = exclave({ downloads: 0 });

  test("revoked wins over a live connection", () => {
    expect(deriveExclavePresence({ ...base, status: "revoked", connected: true })).toBe("revoked");
  });

  test("the hub's connected flag drives the live state", () => {
    expect(deriveExclavePresence({ ...base, connected: true })).toBe("connected");
    expect(deriveExclavePresence({ ...base, connected: false })).toBe("offline");
  });

  test("records without presence fields (older API) read as offline", () => {
    const { connected: _connected, ...olderApi } = base;
    expect(deriveExclavePresence(olderApi as ExclaveRecord)).toBe("offline");
  });
});

describe("isSecretRecord", () => {
  function row(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      id: "sec_1",
      key: "media_api_key",
      type: "login",
      maskedFields: { password: "••••" },
      modes: { plain: false, inject: true, rest: true },
      allowedDomains: ["media.example.com"],
      allowedBins: ["curl"],
      note: "http://media.example.com:8096",
      updatedAt: "2026-11-28T09:00:00.000Z",
      ...overrides,
    };
  }

  test("a complete row passes, provenance or not", () => {
    expect(isSecretRecord(row())).toBe(true);
    expect(
      isSecretRecord(
        row({
          origin: "external",
          source: "home-vault",
          externalRef: "bw-1",
          freshness: { mode: "cache", syncedAt: null },
          sourceEnabled: false,
          externalDeletedAt: null,
        }),
      ),
    ).toBe(true);
  });

  test("the fields the table dereferences are required", () => {
    // The scope cell maps over both arrays: a missing one throws on render.
    expect(isSecretRecord(row({ allowedDomains: undefined }))).toBe(false);
    expect(isSecretRecord(row({ allowedBins: "curl" }))).toBe(false);
    // The search lowercases the note.
    expect(isSecretRecord(row({ note: null }))).toBe(false);
    // Keyed rows need a key.
    expect(isSecretRecord(row({ id: 7 }))).toBe(false);
    expect(isSecretRecord(row({ maskedFields: null }))).toBe(false);
    // The label lookup needs a type it knows.
    expect(isSecretRecord(row({ type: "banana" }))).toBe(false);
    // The pills and the chips read all three flags.
    expect(isSecretRecord(row({ modes: { plain: true, inject: true } }))).toBe(false);
  });

  test("a broken provenance field does not cost the row", () => {
    // A server that predates external sources sends none of these.
    expect(isSecretRecord(row({ source: undefined, externalRef: undefined }))).toBe(true);
    expect(isSecretRecord(row({ externalDeletedAt: "not a date" }))).toBe(true);
    expect(isSecretRecord(null)).toBe(false);
    expect(isSecretRecord("row")).toBe(false);
  });
});

describe("sudo gate shapes", () => {
  test("LEGACY_SUDO is a valid sudo state (the fail-closed fallback)", () => {
    expect(isExclaveSudoState(LEGACY_SUDO)).toBe(true);
    expect(LEGACY_SUDO.enabled).toBe(false);
    expect(LEGACY_SUDO.policy).toBe("always");
    expect(LEGACY_SUDO.allowedBins).toEqual([]);
    expect(LEGACY_SUDO.leaseExpiresAt).toBeNull();
    expect(LEGACY_SUDO.posture).toBeNull();
    expect(LEGACY_SUDO.lastPostureAt).toBeNull();
  });

  test("the server caps are mirrored for client-side feedback", () => {
    expect(SUDO_MAX_ALLOWED_BINS).toBe(64);
    expect(SUDO_MAX_ALLOWED_BIN_LENGTH).toBe(128);
  });

  test("isExclaveRecord does not drop a row over a broken sudo field", () => {
    // The sudo guard belongs to the section, not to the row: a half-built
    // sudo object must not cost the operator the whole exclave row.
    expect(isExclaveRecord(exclave())).toBe(true);
    expect(isExclaveRecord(exclave({ sudo: sudoState() }))).toBe(true);
    expect(
      isExclaveRecord(exclave({ sudo: { enabled: "yes" } as unknown as ExclaveSudoState })),
    ).toBe(true);
  });

  test("canPostureElevate gates on the linux executor posture", () => {
    expect(canPostureElevate(posture())).toBe(true);
    expect(canPostureElevate(posture({ os: "darwin" }))).toBe(false);
    expect(
      canPostureElevate(posture({ executor: { ...posture().executor, available: false } })),
    ).toBe(false);
    expect(canPostureElevate(posture({ executor: { ...posture().executor, callerUid: 0 } }))).toBe(
      false,
    );
  });
});

describe("SudoRequestsResponse", () => {
  test("the statuses re-export carries the five lifecycle values", () => {
    expect(SUDO_REQUEST_STATUSES).toEqual(["pending", "approved", "denied", "expired", "revoked"]);
  });

  test("isSudoRequestsResponse accepts a well-formed envelope", () => {
    expect(isSudoRequestsResponse({ requests: [], nextBefore: null })).toBe(true);
    expect(isSudoRequestsResponse({ requests: [{ id: "sreq_1" }], nextBefore: "cursor_1" })).toBe(
      true,
    );
  });

  test("isSudoRequestsResponse rejects malformed envelopes", () => {
    expect(isSudoRequestsResponse(null)).toBe(false);
    expect(isSudoRequestsResponse("requests")).toBe(false);
    // Missing requests / missing nextBefore.
    expect(isSudoRequestsResponse({ nextBefore: null })).toBe(false);
    expect(isSudoRequestsResponse({ requests: [] })).toBe(false);
    // requests must be an array.
    expect(isSudoRequestsResponse({ requests: null, nextBefore: null })).toBe(false);
    expect(isSudoRequestsResponse({ requests: {}, nextBefore: null })).toBe(false);
    // nextBefore is null or a string — never a number.
    expect(isSudoRequestsResponse({ requests: [], nextBefore: 7 })).toBe(false);
  });

  test("individual rows are not the guard's business (the panel filters them)", () => {
    // A broken row still passes the envelope: isSudoRequestRecord judges it.
    expect(isSudoRequestsResponse({ requests: [{ status: "banana" }], nextBefore: null })).toBe(
      true,
    );
  });
});
