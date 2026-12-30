import { describe, expect, test } from "bun:test";
import {
  KEY_RE as PROTOCOL_KEY_RE,
  MAX_KEY_LENGTH as PROTOCOL_MAX_KEY_LENGTH,
  MAX_SCOPE_ITEMS as PROTOCOL_MAX_SCOPE_ITEMS,
  SOURCE_NAME_MAX_LENGTH as PROTOCOL_SOURCE_NAME_MAX_LENGTH,
  SOURCE_NAME_MIN_LENGTH as PROTOCOL_SOURCE_NAME_MIN_LENGTH,
  SOURCE_NAME_RE as PROTOCOL_SOURCE_NAME_RE,
  SECRET_FIELDS_BY_TYPE,
  SECRET_TYPES,
} from "@muzzle/protocol/vocabulary";
import { exclave, posture, sudoState } from "../../test/fixtures";
import type { ExclaveRecord, ExclaveSudoState, SecretDraft } from "./types";
import {
  canPostureElevate,
  deriveExclavePresence,
  draftToCreateBody,
  draftToPatchBody,
  isExclaveRecord,
  isExclaveSudoState,
  isOpLogEntry,
  isSecretRecord,
  isSourceKindDescriptor,
  isSourceSummary,
  isSudoRequestsResponse,
  KEY_RE,
  LEGACY_SUDO,
  MAX_KEY_LENGTH,
  MAX_SCOPE_ITEMS,
  requiredFieldsFor,
  SECRET_FIELDS,
  SECRET_FIELDS_NOT_RENDERED,
  SOURCE_NAME_MAX_LENGTH,
  SOURCE_NAME_MIN_LENGTH,
  SOURCE_NAME_RE,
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
    modes: { plain: false, inject: true, browser: true },
    allowedDomains: [],
    allowedBins: ["curl"],
    requireApproval: false,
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
      modes: { plain: false, inject: true, browser: true },
      allowedDomains: [],
      allowedBins: ["curl"],
      requireApproval: false,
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
      modes: { plain: false, inject: true, browser: true },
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
    expect(LEGACY_SUDO.leaseExpiresAt).toBeNull();
    expect(LEGACY_SUDO.posture).toBeNull();
    expect(LEGACY_SUDO.lastPostureAt).toBeNull();
  });

  test("the posture carries the agent uid the setup command is prefilled with", () => {
    expect(posture().agentUid).toBe(1000);
    expect(isExclaveSudoState(sudoState())).toBe(true);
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

describe("isOpLogEntry", () => {
  function row(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      id: 1,
      ts: "2026-11-28T09:00:00.000Z",
      exclaveId: "ex_1",
      exclaveName: null,
      sessionId: null,
      opId: 7,
      method: "secrets.get",
      params: "{}",
      paramsTruncated: false,
      status: "ok",
      errorCode: null,
      durationMs: 3,
      sourceId: null,
      ...overrides,
    };
  }

  test("a complete row passes, with or without sourceId", () => {
    expect(isOpLogEntry(row())).toBe(true);
    expect(isOpLogEntry(row({ sourceId: "src_1" }))).toBe(true);
    // Version skew: a gateway that predates sourceId omits the key entirely.
    expect(isOpLogEntry(row({ sourceId: undefined }))).toBe(true);
  });

  test("a wrongly-typed sourceId drops the row", () => {
    expect(isOpLogEntry(row({ sourceId: 7 }))).toBe(false);
    expect(isOpLogEntry(row({ sourceId: {} }))).toBe(false);
  });

  test("the fields the log table dereferences are required", () => {
    expect(isOpLogEntry(row({ status: "banana" }))).toBe(false);
    expect(isOpLogEntry(row({ paramsTruncated: "no" }))).toBe(false);
    expect(isOpLogEntry(row({ opId: "7" }))).toBe(false);
    expect(isOpLogEntry(null)).toBe(false);
  });
});

describe("isSourceSummary", () => {
  function row(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      id: "src_1",
      name: "home-vault",
      kind: "vaultwarden",
      baseUrl: null,
      enabled: true,
      decryptable: true,
      freshness: { mode: "cache", syncedAt: null },
      refreshTtlMs: null,
      maxConcurrent: 1,
      defaultModes: { plain: false, inject: true, browser: true },
      credentialRef: null,
      config: {},
      status: "ready",
      lastError: null,
      createdAt: "2026-11-28T09:00:00.000Z",
      updatedAt: "2026-11-28T09:00:00.000Z",
      ...overrides,
    };
  }

  test("a complete row passes", () => {
    expect(isSourceSummary(row())).toBe(true);
    // Version skew: a gateway that predates defaultModes omits the key.
    expect(isSourceSummary(row({ defaultModes: undefined }))).toBe(true);
  });

  test("an arbitrary status string drops the row (protocol SOURCE_STATUSES)", () => {
    expect(isSourceSummary(row({ status: "banana" }))).toBe(false);
    expect(isSourceSummary(row({ status: "ready " }))).toBe(false);
    for (const status of ["no_driver", "disabled", "locked", "degraded", "unprobed", "ready"]) {
      expect(isSourceSummary(row({ status }))).toBe(true);
    }
  });

  test("an arbitrary freshness mode drops the row (protocol REFRESH_MODES)", () => {
    expect(isSourceSummary(row({ freshness: { mode: "banana", syncedAt: null } }))).toBe(false);
    expect(isSourceSummary(row({ freshness: { mode: "op", syncedAt: null } }))).toBe(true);
  });
});

describe("isSourceKindDescriptor", () => {
  function row(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
      kind: "vaultwarden",
      requiresBaseUrl: true,
      config: {
        fields: [
          {
            name: "baseUrl",
            type: "string",
            required: true,
            label: "Base URL",
          },
        ],
        together: [],
        atLeastOneOf: [],
      },
      ...overrides,
    };
  }

  test("a complete descriptor passes", () => {
    expect(isSourceKindDescriptor(row())).toBe(true);
  });

  test("an arbitrary config-field type drops the descriptor (protocol CONFIG_FIELD_TYPES)", () => {
    const withType = (type: string) =>
      row({
        config: {
          fields: [{ name: "f", type, required: false, label: "F" }],
          together: [],
          atLeastOneOf: [],
        },
      });
    expect(isSourceKindDescriptor(withType("banana"))).toBe(false);
    for (const type of ["string", "email", "env", "secret", "int", "enum"]) {
      expect(isSourceKindDescriptor(withType(type))).toBe(true);
    }
  });
});

describe("secret field vocabulary parity, web side (F15)", () => {
  test("every form field maps to a protocol spec (no undefined lookups)", () => {
    for (const type of SECRET_TYPES) {
      for (const field of SECRET_FIELDS[type]) {
        expect(typeof field.secret, `${type}.${field.name} secret`).toBe("boolean");
        expect(typeof field.required, `${type}.${field.name} required`).toBe("boolean");
      }
    }
  });

  test("the form covers every protocol field except uris (edited apart)", () => {
    for (const type of SECRET_TYPES) {
      const formNames = new Set(SECRET_FIELDS[type].map((field) => field.name));
      for (const spec of SECRET_FIELDS_BY_TYPE[type]) {
        if (spec.name === "uris") continue; // the dialog edits URIs apart
        expect(formNames.has(spec.name), `${type}.${spec.name} missing from the form`).toBe(true);
      }
    }
  });

  test("every protocol-required field is a form field (a valid create is possible)", () => {
    for (const type of SECRET_TYPES) {
      const required = SECRET_FIELDS_BY_TYPE[type]
        .filter((spec) => spec.required)
        .map((spec) => spec.name);
      expect(requiredFieldsFor(type).sort(), `${type} required`).toEqual([...required].sort());
    }
  });
});

describe("secret key and scope limit parity, web side (DRY-17)", () => {
  test("the web re-exports ARE the protocol owners, not local copies", () => {
    expect(KEY_RE).toBe(PROTOCOL_KEY_RE);
    expect(MAX_KEY_LENGTH).toBe(PROTOCOL_MAX_KEY_LENGTH);
    expect(MAX_SCOPE_ITEMS).toBe(PROTOCOL_MAX_SCOPE_ITEMS);
  });

  test("the shared key rule accepts and rejects the same shapes as the protocol", () => {
    expect(KEY_RE.test("media_key")).toBe(true);
    expect(KEY_RE.test("a".repeat(MAX_KEY_LENGTH))).toBe(true);
    expect(KEY_RE.test("a".repeat(MAX_KEY_LENGTH + 1))).toBe(false);
    expect(KEY_RE.test("bad key")).toBe(false);
    expect(KEY_RE.test("")).toBe(false);
  });
});

describe("source-name rule parity, web side (DRY-16 / SSOT-18)", () => {
  test("the web re-exports ARE the protocol owners, not local copies", () => {
    expect(SOURCE_NAME_RE).toBe(PROTOCOL_SOURCE_NAME_RE);
    expect(SOURCE_NAME_MIN_LENGTH).toBe(PROTOCOL_SOURCE_NAME_MIN_LENGTH);
    expect(SOURCE_NAME_MAX_LENGTH).toBe(PROTOCOL_SOURCE_NAME_MAX_LENGTH);
  });

  test("the shared name rule accepts and rejects the same shapes as the protocol", () => {
    expect(SOURCE_NAME_RE.test("home-vault")).toBe(true);
    expect(SOURCE_NAME_RE.test("a")).toBe(true);
    expect(SOURCE_NAME_RE.test("a".repeat(SOURCE_NAME_MAX_LENGTH))).toBe(true);
    expect(SOURCE_NAME_RE.test("a".repeat(SOURCE_NAME_MAX_LENGTH + 1))).toBe(false);
    expect(SOURCE_NAME_RE.test("Home-Vault")).toBe(false);
    expect(SOURCE_NAME_RE.test("-leading-dash")).toBe(false);
    expect(SOURCE_NAME_RE.test("under_score")).toBe(false);
    expect(SOURCE_NAME_RE.test("")).toBe(false);
  });
});

describe("SECRET_FIELDS derivation from the protocol dictionary (0.10.14 T44)", () => {
  test("every dictionary field appears in the form unless explicitly not rendered", () => {
    for (const type of SECRET_TYPES) {
      const formNames = SECRET_FIELDS[type].map((field) => field.name);
      for (const spec of SECRET_FIELDS_BY_TYPE[type]) {
        if (SECRET_FIELDS_NOT_RENDERED[type].includes(spec.name)) {
          // The deliberate exclusion (uris is edited apart) stays excluded.
          expect(formNames, `${type}.${spec.name}`).not.toContain(spec.name);
          continue;
        }
        // A field added to the protocol dictionary can never be omitted
        // silently: it must show up here with the dictionary's policy.
        expect(formNames, `${type}.${spec.name}`).toContain(spec.name);
        const field = SECRET_FIELDS[type].find((entry) => entry.name === spec.name);
        expect(field?.secret, `${type}.${spec.name} secret`).toBe(spec.sensitive);
        expect(field?.required, `${type}.${spec.name} required`).toBe(spec.required);
      }
    }
  });

  test("the display order and presentation survive the derivation", () => {
    expect(SECRET_FIELDS.card.map((field) => field.name)).toEqual([
      "number",
      "cardholderName",
      "brand",
      "expMonth",
      "expYear",
      "code",
    ]);
    expect(SECRET_FIELDS.login.map((field) => field.name)).toEqual([
      "username",
      "password",
      "totp",
    ]);
    expect(SECRET_FIELDS.text[0]?.label).toBe("Value");
    expect(SECRET_FIELDS.note[0]?.label).toBe("Note");
  });
});
