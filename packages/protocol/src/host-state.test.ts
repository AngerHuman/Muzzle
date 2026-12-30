import { describe, expect, test } from "bun:test";
import {
  DEFAULT_EXECD_STATE_DIR,
  DEFAULT_HOST_STATE_PATH,
  EXECD_STATE_DIR_NAME,
  HOST_STATE_KEYS,
  HOST_STATE_VERSION,
  type HostState,
  type HostStateProblem,
  hostIdFromUuid,
  isHostState,
  mergeHostState,
  validateHostState,
} from "./host-state";

/**
 * The host.json contract (SSOT-02, SSOT-12): one closed schema shared by the
 * installer (writer) and the executor (reader), and one owner for the state
 * directory / host-state path constants.
 */

const VALID: HostState = {
  v: HOST_STATE_VERSION,
  hostId: "host_0194f0c0-1111-7222-8333-444455556666",
  allowedUids: [1000],
  allowedExclaves: ["ex_b9b8d009"],
};

describe("validateHostState", () => {
  test("accepts a well-formed state", () => {
    const result = validateHostState(VALID);
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.state).toEqual(VALID);
    expect(isHostState(VALID)).toBe(true);
  });

  test("rejects an unknown top-level key (SSOT-02, fail closed)", () => {
    // The pre-0.10.13 gap: the executor refused extra keys with its own
    // allowlist while the installer accepted them (and dropped them on
    // rewrite). The shared validator now refuses them for both sides.
    const result = validateHostState({ ...VALID, extraField: true });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.problem).toBe("unknown_key");
      expect(result.message).toContain('unknown key "extraField"');
    }
    expect(isHostState({ ...VALID, extraField: true })).toBe(false);
  });

  test("the unknown-key check runs before the field checks", () => {
    // Fail-closed precedence: an unknown key is reported even when a known
    // field is also broken, so the operator fixes the schema first.
    const result = validateHostState({ ...VALID, v: 99, extraField: true });
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.problem).toBe("unknown_key");
  });

  test("rejects every field violation, naming the field", () => {
    const cases: Array<[Record<string, unknown>, HostStateProblem]> = [
      [{ ...VALID, v: 2 }, "v"],
      [{ ...VALID, hostId: "host" }, "hostId"],
      [{ ...VALID, allowedUids: "1000" }, "allowedUids"],
      [{ ...VALID, allowedUids: [0] }, "allowedUids_entry"],
      [{ ...VALID, allowedUids: [1000, 1000] }, "allowedUids_duplicate"],
      [{ ...VALID, allowedExclaves: "ex" }, "allowedExclaves"],
      [{ ...VALID, allowedExclaves: [""] }, "allowedExclaves_entry"],
      [{ ...VALID, allowedExclaves: ["ex_a", "ex_a"] }, "allowedExclaves_duplicate"],
    ];
    for (const [value, problem] of cases) {
      const result = validateHostState(value);
      expect(result.ok).toBe(false);
      if (!result.ok) expect(result.problem).toBe(problem);
    }
    expect(validateHostState(null).ok).toBe(false);
    expect(validateHostState([]).ok).toBe(false);
    expect(validateHostState("host").ok).toBe(false);
  });

  test("the key list is exactly the documented schema", () => {
    expect([...HOST_STATE_KEYS]).toEqual(["v", "hostId", "allowedUids", "allowedExclaves"]);
  });
});

describe("mergeHostState", () => {
  test("a fresh state mints the identity; a re-run only appends", () => {
    const fresh = mergeHostState(null, {
      uid: 1000,
      exclaveId: "ex_a",
      newHostId: () => hostIdFromUuid("0194f0c0-1111-7222-8333-444455556666"),
    });
    expect(fresh.hostId).toBe("host_0194f0c0-1111-7222-8333-444455556666");
    expect(fresh.allowedUids).toEqual([1000]);
    expect(fresh.allowedExclaves).toEqual(["ex_a"]);

    const merged = mergeHostState(fresh, {
      uid: 1001,
      exclaveId: "ex_b",
      newHostId: () => {
        throw new Error("hostId must never be re-minted");
      },
    });
    expect(merged.hostId).toBe(fresh.hostId);
    expect(merged.allowedUids).toEqual([1000, 1001]);
    expect(merged.allowedExclaves).toEqual(["ex_a", "ex_b"]);

    // Idempotent re-run: no duplicate entries.
    const again = mergeHostState(merged, {
      uid: 1000,
      exclaveId: "ex_a",
      newHostId: () => "host_never",
    });
    expect(again).toEqual(merged);
    // The merged state still passes the closed schema.
    expect(validateHostState(again).ok).toBe(true);
  });
});

describe("state directory and path constants (SSOT-12)", () => {
  test("the host-state path derives from the shared state directory", () => {
    expect(EXECD_STATE_DIR_NAME).toBe("muzzle-execd");
    expect(DEFAULT_EXECD_STATE_DIR).toBe("/var/lib/muzzle-execd");
    expect(DEFAULT_HOST_STATE_PATH).toBe("/var/lib/muzzle-execd/host.json");
    expect(DEFAULT_HOST_STATE_PATH).toBe(`${DEFAULT_EXECD_STATE_DIR}/host.json`);
  });
});
