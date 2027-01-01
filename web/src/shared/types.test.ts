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
import { exclave, exclaveSession, opLogEntry, posture, sudoState } from "../../test/fixtures";
import type { ExclaveRecord, ExclaveSudoState, SecretDraft } from "./types";
import {
  canPostureElevate,
  deriveExclavePresence,
  draftToCreateBody,
  draftToPatchBody,
  isAdminOperationProjection,
  isBrowserLiveAuthOkFrame,
  isBrowserLiveErrorFrame,
  isBrowserLiveFrameSuppressedFrame,
  isBrowserLiveTakeoverStateFrame,
  isBrowserLiveTicketResponse,
  isBrowserSessionProjection,
  isBrowserTakeoverClaimResponse,
  isBrowserTakeoverProjection,
  isBrowserTakeoverReleaseResponse,
  isBrowserTakeoverUpdatedPayload,
  isExclaveRecord,
  isExclaveSession,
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

describe("wire guards, DTO-backed characterization (CR17-02)", () => {
  // Every vector below pins the accept/reject behavior the handwritten guards
  // had before the @muzzle/validator migration, field by field.

  test("isExclaveRecord: optional fields tolerate absent/null, required ones do not", () => {
    const base = exclave();
    expect(isExclaveRecord(base)).toBe(true);
    // Optional nullable strings: absent, null or string all pass.
    expect(isExclaveRecord({ ...base, lastSeenAt: undefined })).toBe(true);
    expect(isExclaveRecord({ ...base, lastSeenAt: null })).toBe(true);
    expect(isExclaveRecord({ ...base, lastSeenAt: "2026-11-27T09:00:00.000Z" })).toBe(true);
    expect(isExclaveRecord({ ...base, lastSeenAt: 7 })).toBe(false);
    // Optional boolean: absent or boolean, never null.
    expect(isExclaveRecord({ ...base, connected: undefined })).toBe(true);
    expect(isExclaveRecord({ ...base, connected: null })).toBe(false);
    expect(isExclaveRecord({ ...base, connected: "yes" })).toBe(false);
    // Optional number: finite only.
    expect(isExclaveRecord({ ...base, activeSessions: undefined })).toBe(true);
    expect(isExclaveRecord({ ...base, activeSessions: null })).toBe(false);
    expect(isExclaveRecord({ ...base, activeSessions: Number.NaN })).toBe(false);
    expect(isExclaveRecord({ ...base, activeSessions: 3 })).toBe(true);
    // Required numbers keep the old typeof semantics (NaN was never rejected).
    expect(isExclaveRecord({ ...base, sizeBytes: Number.NaN })).toBe(true);
    expect(isExclaveRecord({ ...base, sizeBytes: "1" })).toBe(false);
    // Required strings.
    expect(isExclaveRecord({ ...base, name: undefined })).toBe(false);
    expect(isExclaveRecord({ ...base, name: null })).toBe(false);
  });

  test("isExclaveRecord: enums and pass-through fields", () => {
    const base = exclave();
    expect(isExclaveRecord({ ...base, status: "revoked" })).toBe(true);
    expect(isExclaveRecord({ ...base, status: "banana" })).toBe(false);
    expect(isExclaveRecord({ ...base, target: "bun-darwin-arm64" })).toBe(true);
    expect(isExclaveRecord({ ...base, target: "nope" })).toBe(false);
    // updateStatus: absent or a known status; null is not a status.
    expect(isExclaveRecord({ ...base, updateStatus: undefined })).toBe(true);
    expect(isExclaveRecord({ ...base, updateStatus: "staged" })).toBe(true);
    expect(isExclaveRecord({ ...base, updateStatus: "banana" })).toBe(false);
    expect(isExclaveRecord({ ...base, updateStatus: null })).toBe(false);
    // The sudo projection is passed through unvalidated (unknown key).
    expect(isExclaveRecord({ ...base, sudo: { enabled: "yes" } })).toBe(true);
  });

  test("isExclaveSession: the nullable fields require their key (null or string)", () => {
    const base = exclaveSession();
    expect(isExclaveSession(base)).toBe(true);
    expect(isExclaveSession({ ...base, exclaveName: null })).toBe(true);
    expect(isExclaveSession({ ...base, exclaveName: "laptop" })).toBe(true);
    // An absent key fails — the server always sends these keys.
    const { exclaveName: _drop, ...missing } = base;
    expect(isExclaveSession(missing)).toBe(false);
    expect(isExclaveSession({ ...base, exclaveName: undefined })).toBe(false);
    expect(isExclaveSession({ ...base, exclaveName: 7 })).toBe(false);
    // durationSeconds: null or number, key required.
    expect(isExclaveSession({ ...base, durationSeconds: 12 })).toBe(true);
    expect(isExclaveSession({ ...base, durationSeconds: "12" })).toBe(false);
    const { durationSeconds: _dropDuration, ...noDuration } = base;
    expect(isExclaveSession(noDuration)).toBe(false);
  });

  test("isOpLogEntry: opId required-nullable, sourceId tolerant of absence", () => {
    const base = opLogEntry();
    expect(isOpLogEntry(base)).toBe(true);
    expect(isOpLogEntry({ ...base, opId: null })).toBe(true);
    expect(isOpLogEntry({ ...base, opId: 7 })).toBe(true);
    expect(isOpLogEntry({ ...base, opId: 7.5 })).toBe(false);
    expect(isOpLogEntry({ ...base, opId: "7" })).toBe(false);
    const { opId: _drop, ...noOpId } = base;
    expect(isOpLogEntry(noOpId)).toBe(false);
    // sourceId: absent, null or string (version skew), never a number.
    expect(isOpLogEntry({ ...base, sourceId: undefined })).toBe(true);
    expect(isOpLogEntry({ ...base, sourceId: null })).toBe(true);
    expect(isOpLogEntry({ ...base, sourceId: "src_1" })).toBe(true);
    expect(isOpLogEntry({ ...base, sourceId: 7 })).toBe(false);
    // The other nullable fields require their key.
    const { method: _dropMethod, ...noMethod } = base;
    expect(isOpLogEntry(noMethod)).toBe(false);
    // id is a safe integer; status is the ok/err vocabulary.
    expect(isOpLogEntry({ ...base, id: 1.5 })).toBe(false);
    expect(isOpLogEntry({ ...base, status: "err" })).toBe(true);
    expect(isOpLogEntry({ ...base, status: "banana" })).toBe(false);
  });

  test("isAdminOperationProjection: expiresAt required-nullable, decision fields optional-not-null", () => {
    const base = {
      operationId: "op_1",
      exclaveId: "ex_1",
      kind: "sudo.exec",
      status: "waiting_human",
      requiresApproval: true,
      summary: "sudo systemctl restart nginx",
      createdAt: "2026-12-12T09:59:00.000Z",
      updatedAt: "2026-12-12T09:59:00.000Z",
      expiresAt: null as string | null,
    };
    expect(isAdminOperationProjection(base)).toBe(true);
    expect(isAdminOperationProjection({ ...base, expiresAt: "2026-12-12T10:04:00.000Z" })).toBe(
      true,
    );
    // expiresAt key required, null or string.
    const { expiresAt: _drop, ...noExpiry } = base;
    expect(isAdminOperationProjection(noExpiry)).toBe(false);
    expect(isAdminOperationProjection({ ...base, expiresAt: 7 })).toBe(false);
    // decisionActor/decisionNote/errorCode: absent or string, never null.
    expect(isAdminOperationProjection({ ...base, decisionActor: undefined })).toBe(true);
    expect(isAdminOperationProjection({ ...base, decisionActor: "Ops" })).toBe(true);
    expect(isAdminOperationProjection({ ...base, decisionActor: null })).toBe(false);
    expect(isAdminOperationProjection({ ...base, errorCode: null })).toBe(false);
    // status vocabulary and the requiresApproval flag.
    expect(isAdminOperationProjection({ ...base, status: "banana" })).toBe(false);
    expect(isAdminOperationProjection({ ...base, requiresApproval: "yes" })).toBe(false);
    // details is projected per kind and passed through unvalidated.
    expect(
      isAdminOperationProjection({ ...base, details: { argsCount: 3, argsPreview: ["a", 1] } }),
    ).toBe(true);
  });

  test("isSecretRecord: modes nested, fields map, maskedFields array narrowing", () => {
    const base = {
      id: "sec_1",
      key: "media_api_key",
      type: "login",
      note: "n",
      updatedAt: "2026-11-28T09:00:00.000Z",
      maskedFields: { password: "••••" },
      modes: { plain: false, inject: true, browser: true },
      allowedDomains: [] as string[],
      allowedBins: ["curl"],
    };
    expect(isSecretRecord(base)).toBe(true);
    // maskedFields: a plain object; the old check also accepted arrays —
    // intentional narrowing (CR17-02), no producer ever sends one.
    expect(isSecretRecord({ ...base, maskedFields: {} })).toBe(true);
    expect(isSecretRecord({ ...base, maskedFields: [] })).toBe(false);
    expect(isSecretRecord({ ...base, maskedFields: null })).toBe(false);
    // modes: all three flags required, extra keys tolerated.
    expect(isSecretRecord({ ...base, modes: { plain: true, inject: true } })).toBe(false);
    expect(isSecretRecord({ ...base, modes: null })).toBe(false);
    expect(
      isSecretRecord({ ...base, modes: { plain: true, inject: true, browser: false, extra: 1 } }),
    ).toBe(true);
    // fields: absent or a string map; null, arrays and non-string values fail.
    expect(isSecretRecord({ ...base, fields: undefined })).toBe(true);
    expect(isSecretRecord({ ...base, fields: { a: "x" } })).toBe(true);
    expect(isSecretRecord({ ...base, fields: null })).toBe(false);
    expect(isSecretRecord({ ...base, fields: [] })).toBe(false);
    expect(isSecretRecord({ ...base, fields: { a: 1 } })).toBe(false);
    // Scope arrays are required and string-only.
    expect(isSecretRecord({ ...base, allowedDomains: undefined })).toBe(false);
    expect(isSecretRecord({ ...base, allowedBins: [1] })).toBe(false);
    // Provenance: source/externalRef optional-nullable, the rest pass through.
    expect(isSecretRecord({ ...base, source: null })).toBe(true);
    expect(isSecretRecord({ ...base, source: 7 })).toBe(false);
    expect(isSecretRecord({ ...base, origin: "external", freshness: { mode: "cache" } })).toBe(
      true,
    );
    expect(isSecretRecord({ ...base, type: "banana" })).toBe(false);
  });

  test("isSourceSummary: defaultModes absent-ok/null-rejected, config array narrowing", () => {
    const base = {
      id: "src_1",
      name: "home-vault",
      kind: "vaultwarden",
      enabled: true,
      decryptable: true,
      status: "ready",
      freshness: { mode: "cache", syncedAt: null as string | null },
      config: {},
    };
    expect(isSourceSummary(base)).toBe(true);
    // defaultModes: absent on older gateways; null is rejected, not read as absent.
    expect(isSourceSummary({ ...base, defaultModes: undefined })).toBe(true);
    expect(isSourceSummary({ ...base, defaultModes: null })).toBe(false);
    expect(
      isSourceSummary({ ...base, defaultModes: { plain: false, inject: true, browser: true } }),
    ).toBe(true);
    expect(isSourceSummary({ ...base, defaultModes: { plain: false } })).toBe(false);
    // freshness: required nested object with a known mode.
    const { freshness: _drop, ...noFreshness } = base;
    expect(isSourceSummary(noFreshness)).toBe(false);
    expect(isSourceSummary({ ...base, freshness: null })).toBe(false);
    expect(isSourceSummary({ ...base, freshness: { mode: "banana", syncedAt: null } })).toBe(false);
    expect(isSourceSummary({ ...base, freshness: { mode: "op" } })).toBe(true);
    expect(isSourceSummary({ ...base, freshness: { mode: "op", syncedAt: 7 } })).toBe(false);
    // config: a plain object; arrays are an intentional narrowing (CR17-02).
    expect(isSourceSummary({ ...base, config: [] })).toBe(false);
    expect(isSourceSummary({ ...base, config: null })).toBe(false);
    // lastError/credentialRef: absent, null or string.
    expect(isSourceSummary({ ...base, lastError: undefined })).toBe(true);
    expect(isSourceSummary({ ...base, lastError: null })).toBe(true);
    expect(isSourceSummary({ ...base, lastError: 7 })).toBe(false);
  });

  test("isSourceKindDescriptor: nested config field vectors", () => {
    const field = { name: "f", type: "string", label: "F", required: true };
    const base = {
      kind: "vaultwarden",
      requiresBaseUrl: true,
      config: { fields: [field], together: [] as string[][], atLeastOneOf: [] as string[] },
    };
    expect(isSourceKindDescriptor(base)).toBe(true);
    // values: absent or a string array; null and non-string items fail.
    expect(
      isSourceKindDescriptor({
        ...base,
        config: { ...base.config, fields: [{ ...field, values: ["a", "b"] }] },
      }),
    ).toBe(true);
    expect(
      isSourceKindDescriptor({
        ...base,
        config: { ...base.config, fields: [{ ...field, values: null }] },
      }),
    ).toBe(false);
    expect(
      isSourceKindDescriptor({
        ...base,
        config: { ...base.config, fields: [{ ...field, values: [1] }] },
      }),
    ).toBe(false);
    // together: an array of string arrays.
    expect(
      isSourceKindDescriptor({ ...base, config: { ...base.config, together: [["a", "b"]] } }),
    ).toBe(true);
    expect(isSourceKindDescriptor({ ...base, config: { ...base.config, together: ["a"] } })).toBe(
      false,
    );
    expect(
      isSourceKindDescriptor({ ...base, config: { ...base.config, together: [["a", 1]] } }),
    ).toBe(false);
    // The relation arrays are required.
    const { atLeastOneOf: _drop, ...noAtLeastOneOf } = base.config;
    expect(isSourceKindDescriptor({ ...base, config: noAtLeastOneOf })).toBe(false);
    // config itself must be an object with the nested shape.
    expect(isSourceKindDescriptor({ ...base, config: null })).toBe(false);
    expect(isSourceKindDescriptor({ ...base, config: [] })).toBe(false);
    // Extra descriptor keys (min/max/hint) pass through unvalidated.
    expect(
      isSourceKindDescriptor({
        ...base,
        config: { ...base.config, fields: [{ ...field, min: 1, hint: "h" }] },
      }),
    ).toBe(true);
    expect(isSourceKindDescriptor({ ...base, requiresBaseUrl: "yes" })).toBe(false);
  });

  test("every guard rejects top-level non-objects and never mutates its input", () => {
    const guards = [
      isExclaveRecord,
      isExclaveSession,
      isOpLogEntry,
      isAdminOperationProjection,
      isSecretRecord,
      isSourceSummary,
      isSourceKindDescriptor,
    ];
    for (const guard of guards) {
      expect(guard(null)).toBe(false);
      expect(guard([])).toBe(false);
      expect(guard("row")).toBe(false);
      expect(guard(7)).toBe(false);
    }
    // The guards answer true/false only; the caller's object is never replaced.
    const row = {
      id: "sec_1",
      key: "k",
      type: "login",
      note: "n",
      updatedAt: "u",
      maskedFields: { password: "x" },
      modes: { plain: false, inject: true, browser: true },
      allowedDomains: [],
      allowedBins: [],
      extra: { nested: [1, 2] },
    };
    const snapshot = JSON.stringify(row);
    expect(isSecretRecord(row)).toBe(true);
    expect(JSON.stringify(row)).toBe(snapshot);
  });
});

// --- HITP Phase 1 PR 5: the browser live-view wire guards ---------------------------

describe("browser live-view wire guards", () => {
  const takeover = {
    status: "requested",
    operationId: "op_1",
    reason: "Need a human",
    claimedBy: null,
    expiresAt: "2026-12-12T10:04:00.000Z",
    viewerCount: 2,
  };
  const sessionRow = {
    sessionId: "bs_0123456789abcdef0123456789abcdef",
    exclaveId: "ex_1",
    status: "active",
    urlHost: "login.poc.test",
    createdAt: "2026-12-12T09:59:00.000Z",
    grantExpiresAt: "2026-12-12T10:59:00.000Z",
    takeover,
  };

  test("isBrowserSessionProjection: every dereferenced field is checked", () => {
    expect(isBrowserSessionProjection(sessionRow)).toBe(true);
    expect(isBrowserSessionProjection({ ...sessionRow, urlHost: null })).toBe(true);
    expect(isBrowserSessionProjection({ ...sessionRow, status: "terminated" })).toBe(true);
    // Enum fields reject unknown values.
    expect(isBrowserSessionProjection({ ...sessionRow, status: "banana" })).toBe(false);
    expect(
      isBrowserSessionProjection({ ...sessionRow, takeover: { ...takeover, status: "banana" } }),
    ).toBe(false);
    // Required keys must be present with the right type.
    expect(isBrowserSessionProjection({ ...sessionRow, sessionId: 42 })).toBe(false);
    expect(isBrowserSessionProjection({ ...sessionRow, urlHost: 42 })).toBe(false);
    const { grantExpiresAt: _drop, ...noGrant } = sessionRow;
    expect(isBrowserSessionProjection(noGrant)).toBe(false);
    // The nested takeover projection is validated, not passed through.
    expect(isBrowserSessionProjection({ ...sessionRow, takeover: { status: "none" } })).toBe(false);
    expect(isBrowserSessionProjection({ ...sessionRow, takeover: null })).toBe(false);
    // viewerCount: optional, but an int >= 0 when present.
    expect(
      isBrowserSessionProjection({
        ...sessionRow,
        takeover: { ...takeover, viewerCount: undefined },
      }),
    ).toBe(true);
    expect(
      isBrowserSessionProjection({ ...sessionRow, takeover: { ...takeover, viewerCount: -1 } }),
    ).toBe(false);
    expect(
      isBrowserSessionProjection({ ...sessionRow, takeover: { ...takeover, viewerCount: 1.5 } }),
    ).toBe(false);
  });

  test("isBrowserTakeoverProjection: nullable fields require their key", () => {
    expect(isBrowserTakeoverProjection(takeover)).toBe(true);
    expect(isBrowserTakeoverProjection({ ...takeover, reason: null })).toBe(true);
    expect(isBrowserTakeoverProjection({ ...takeover, reason: 7 })).toBe(false);
    const { claimedBy: _drop, ...noClaimedBy } = takeover;
    expect(isBrowserTakeoverProjection(noClaimedBy)).toBe(false);
    expect(isBrowserTakeoverProjection({ ...takeover, status: "active" })).toBe(true);
    expect(isBrowserTakeoverProjection({ ...takeover, status: "none" })).toBe(true);
  });

  test("the REST answer guards check their full shapes", () => {
    expect(
      isBrowserLiveTicketResponse({
        ticket: "ab".repeat(32),
        expiresAt: "2026-12-12T10:00:30.000Z",
      }),
    ).toBe(true);
    expect(isBrowserLiveTicketResponse({ ticket: "ab" })).toBe(false);
    expect(isBrowserLiveTicketResponse({ ticket: 42, expiresAt: "x" })).toBe(false);

    const claim = {
      leaseId: `lse_${"ab".repeat(16)}`,
      status: "active",
      operationId: "op_1",
      expiresAt: "2026-12-12T10:14:00.000Z",
      claimedBy: "Ops",
      takeover: { ...takeover, status: "active" },
    };
    expect(isBrowserTakeoverClaimResponse(claim)).toBe(true);
    expect(isBrowserTakeoverClaimResponse({ ...claim, takeover: null })).toBe(true);
    expect(isBrowserTakeoverClaimResponse({ ...claim, leaseId: 7 })).toBe(false);
    expect(isBrowserTakeoverClaimResponse({ ...claim, takeover: { status: "active" } })).toBe(
      false,
    );

    const release = {
      ok: true,
      released: true,
      operationId: null,
      takeover: { ...takeover, status: "none", operationId: null, reason: null, expiresAt: null },
    };
    expect(isBrowserTakeoverReleaseResponse(release)).toBe(true);
    expect(isBrowserTakeoverReleaseResponse({ ...release, ok: "yes" })).toBe(false);
    expect(isBrowserTakeoverReleaseResponse({ ...release, takeover: null })).toBe(true);
  });

  test("isBrowserTakeoverUpdatedPayload mirrors the protocol admin-event payload", () => {
    const payload = {
      sessionId: "bs_1",
      status: "active",
      operationId: null,
      reason: null,
      claimedBy: "Ops",
      expiresAt: null,
    };
    expect(isBrowserTakeoverUpdatedPayload(payload)).toBe(true);
    expect(isBrowserTakeoverUpdatedPayload({ ...payload, status: "banana" })).toBe(false);
    expect(isBrowserTakeoverUpdatedPayload({ ...payload, sessionId: 7 })).toBe(false);
    // viewerCount is NOT part of the event payload shape's required keys, but
    // an extra key is tolerated (unknown keys are stripped, not rejected).
    expect(isBrowserTakeoverUpdatedPayload({ ...payload, viewerCount: 3 })).toBe(true);
  });

  test("the WS frame guards validate the control plane", () => {
    const authOk = {
      type: "auth_ok",
      role: "controller",
      takeover: { ...takeover, status: "active" },
      viewport: { width: 800, height: 600 },
    };
    expect(isBrowserLiveAuthOkFrame(authOk)).toBe(true);
    expect(isBrowserLiveAuthOkFrame({ ...authOk, role: "viewer" })).toBe(true);
    expect(isBrowserLiveAuthOkFrame({ ...authOk, role: "superuser" })).toBe(false);
    expect(isBrowserLiveAuthOkFrame({ ...authOk, takeover: null, viewport: null })).toBe(true);
    expect(isBrowserLiveAuthOkFrame({ ...authOk, viewport: { width: 0, height: 600 } })).toBe(
      false,
    );
    expect(isBrowserLiveAuthOkFrame({ ...authOk, viewport: { width: 800 } })).toBe(false);

    expect(
      isBrowserLiveFrameSuppressedFrame({ type: "frame_suppressed", seq: 7, reason: "sensitive" }),
    ).toBe(true);
    expect(
      isBrowserLiveFrameSuppressedFrame({ type: "frame_suppressed", seq: 7, reason: "unmaskable" }),
    ).toBe(true);
    expect(
      isBrowserLiveFrameSuppressedFrame({ type: "frame_suppressed", seq: 7, reason: "odd" }),
    ).toBe(false);
    expect(
      isBrowserLiveFrameSuppressedFrame({ type: "frame_suppressed", seq: -1, reason: "sensitive" }),
    ).toBe(false);

    expect(
      isBrowserLiveTakeoverStateFrame({ type: "takeover_state", takeover: { ...takeover } }),
    ).toBe(true);
    expect(isBrowserLiveTakeoverStateFrame({ type: "takeover_state", takeover: null })).toBe(false);

    expect(
      isBrowserLiveErrorFrame({ type: "error", code: "shortcut_blocked", message: "No." }),
    ).toBe(true);
    expect(isBrowserLiveErrorFrame({ type: "error", code: 7, message: "No." })).toBe(false);
  });

  test("the browser guards reject non-objects", () => {
    const guards = [
      isBrowserSessionProjection,
      isBrowserTakeoverProjection,
      isBrowserLiveTicketResponse,
      isBrowserTakeoverClaimResponse,
      isBrowserTakeoverReleaseResponse,
      isBrowserTakeoverUpdatedPayload,
      isBrowserLiveAuthOkFrame,
      isBrowserLiveFrameSuppressedFrame,
      isBrowserLiveTakeoverStateFrame,
      isBrowserLiveErrorFrame,
    ];
    for (const guard of guards) {
      expect(guard(null)).toBe(false);
      expect(guard([])).toBe(false);
      expect(guard("row")).toBe(false);
      expect(guard(7)).toBe(false);
    }
  });
});
