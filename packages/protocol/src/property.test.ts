import { describe, expect, test } from "bun:test";
import * as fc from "fast-check";
import {
  EXECD_OPS,
  type ExecdOp,
  ExecdProtocolError,
  type ExecdRequest,
  parseExecdRequest,
} from "./execd";
import { HOST_ID_RE } from "./host-state";
import { isValidPosture } from "./sudo";

/**
 * Property/fuzz coverage for the two protocol-boundary predicates the sudo
 * gate leans on: `parseExecdRequest` (the NDJSON frame parser every execd
 * request crosses) and `isValidPosture` (the attest-time posture guard).
 * Bounded `fc.assert` style mirrors `packages/wire/src/property.test.ts`.
 *
 * The oracles here are re-derived from the documented wire contract, not
 * copied from the implementation, so a guard that drifts from the contract
 * fails here even when the deterministic suites still pass.
 */

// ---------------------------------------------------------------------------
// parseExecdRequest
// ---------------------------------------------------------------------------

const arbOp = fc.constantFrom(...EXECD_OPS);
const arbId = fc.integer({ min: 0, max: 0x7fffffff });
const arbParams = fc.dictionary(fc.string({ maxLength: 12 }), fc.jsonValue(), { maxKeys: 6 });

/** Reads the echo id the contract documents for one raw line, independently of the parser. */
function expectedEchoId(line: string): number | null {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return null;
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  const rawId = (value as Record<string, unknown>).id;
  return typeof rawId === "number" && Number.isSafeInteger(rawId) && rawId >= 0 ? rawId : null;
}

function expectBadRequest(line: string): ExecdProtocolError {
  let thrown: unknown;
  try {
    parseExecdRequest(line);
  } catch (error) {
    thrown = error;
  }
  expect(thrown).toBeInstanceOf(ExecdProtocolError);
  const error = thrown as ExecdProtocolError;
  expect(error.code).toBe("bad_request");
  return error;
}

describe("property: parseExecdRequest", () => {
  test("correctly generated frames round-trip (params optional, JSON-canonical)", () => {
    fc.assert(
      fc.property(
        fc.record({
          id: arbId,
          op: arbOp,
          params: fc.option(arbParams, { nil: undefined }),
        }),
        ({ id, op, params }) => {
          const frame: Record<string, unknown> = { id, op };
          if (params !== undefined) frame.params = params;
          const line = JSON.stringify(frame);
          // The wire expectation is the JSON-canonical form of the frame:
          // `-0` and similar doubles canonicalize through the text format.
          const wire = JSON.parse(line) as {
            id: number;
            op: ExecdOp;
            params?: Record<string, unknown>;
          };
          expect(parseExecdRequest(line)).toEqual({
            id: wire.id,
            op: wire.op,
            params: wire.params ?? {},
          });
        },
      ),
      { numRuns: 200 },
    );
  });

  test("an id that is not a non-negative safe integer is one bad_request with no echoed id", () => {
    const arbBadId = fc.oneof(
      fc.integer({ min: -0x7fffffff, max: -1 }),
      fc.double({ min: 0.5, max: 1000, noInteger: true, noNaN: true }),
      fc.constant(Number.MAX_SAFE_INTEGER + 1),
      fc.constant(undefined), // the id key is absent from the frame
      fc.string(),
      fc.constant(null),
      fc.boolean(),
      fc.array(fc.jsonValue(), { maxLength: 3 }),
      fc.object(),
    );
    fc.assert(
      fc.property(arbBadId, arbOp, arbParams, (badId, op, params) => {
        const line = JSON.stringify({ id: badId, op, params });
        const error = expectBadRequest(line);
        expect(error.id).toBeNull();
      }),
      { numRuns: 200 },
    );
  });

  test("a readable id is echoed when only the op or the params are wrong", () => {
    const arbBadOp = fc.oneof(
      fc.string().filter((s) => !(EXECD_OPS as readonly string[]).includes(s)),
      fc.integer(),
      fc.constant(null),
      fc.constant(undefined), // the op key is absent from the frame
      fc.boolean(),
      fc.array(fc.jsonValue(), { maxLength: 2 }),
      fc.object(),
    );
    const arbBadParams = fc.oneof(
      fc.constant(null),
      fc.array(fc.jsonValue(), { maxLength: 3 }),
      fc.string(),
      fc.integer(),
      fc.boolean(),
    );
    fc.assert(
      fc.property(
        arbId,
        arbOp,
        fc.constantFrom("op", "params"),
        arbBadOp,
        arbBadParams,
        (id, op, which, badOp, badParams) => {
          const frame =
            which === "op" ? { id, op: badOp, params: {} } : { id, op, params: badParams };
          const error = expectBadRequest(JSON.stringify(frame));
          expect(error.id).toBe(id);
        },
      ),
      { numRuns: 200 },
    );
  });

  test("arbitrary and corrupted lines only ever escape an ExecdProtocolError with the documented echo id", () => {
    // A valid frame with random character-level corruption: reaches the
    // op/params stages instead of stopping at "invalid JSON" every time.
    const arbCorruptedFrame = fc
      .record({ id: arbId, op: arbOp, params: arbParams })
      .chain((frame) =>
        fc
          .tuple(
            fc.array(
              fc.tuple(fc.integer({ min: 0, max: 48 }), fc.string({ minLength: 1, maxLength: 2 })),
              { maxLength: 3 },
            ),
            fc.integer({ min: 0, max: 48 }),
          )
          .map(([edits, cut]) => {
            const chars = JSON.stringify(frame).slice(0, cut).split("");
            for (const [index, replacement] of edits) {
              if (index < chars.length) chars[index] = replacement;
            }
            return chars.join("");
          }),
      );

    let rejected = 0;
    fc.assert(
      fc.property(
        fc.oneof(
          fc.string(),
          fc.jsonValue().map((value) => JSON.stringify(value)),
          arbCorruptedFrame,
        ),
        (line) => {
          let parsed: ExecdRequest | undefined;
          let thrown: unknown;
          try {
            parsed = parseExecdRequest(line);
          } catch (error) {
            thrown = error;
          }
          if (thrown !== undefined) {
            rejected += 1;
            expect(thrown).toBeInstanceOf(ExecdProtocolError);
            const error = thrown as ExecdProtocolError;
            expect(error.code).toBe("bad_request");
            // The echo id follows the documented rule on every fuzzed input:
            // echoed when the frame carried a readable id, null otherwise.
            expect(error.id).toBe(expectedEchoId(line));
            return;
          }
          expect(parsed).toBeDefined();
          if (parsed === undefined) throw new Error("parser returned undefined");
          expect(Number.isSafeInteger(parsed.id) && parsed.id >= 0).toBe(true);
          expect((EXECD_OPS as readonly string[]).includes(parsed.op)).toBe(true);
          expect(typeof parsed.params).toBe("object");
          expect(parsed.params).not.toBeNull();
          expect(Array.isArray(parsed.params)).toBe(false);
        },
      ),
      { numRuns: 300 },
    );
    // The fuzz really reached the rejection path (arbitrary strings are
    // overwhelmingly not valid frames).
    expect(rejected).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// isValidPosture
// ---------------------------------------------------------------------------

const HOST_ID_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-";
const arbHostId = fc
  .array(fc.constantFrom(...HOST_ID_CHARS), { minLength: 8, maxLength: 128 })
  .map((chars) => chars.join(""));
const arbNullableString = fc.oneof(fc.constant(null), fc.string({ maxLength: 32 }));
const arbNullableUid = fc.oneof(
  fc.constant(null),
  fc.integer({ min: -0x7fffffff, max: 0x7fffffff }),
);

/** A posture that satisfies every guard clause, with all optional/nullable variation. */
const arbValidPosture = fc.record({
  os: fc.constantFrom("linux", "darwin", "win32"),
  arch: fc.string({ maxLength: 16 }),
  agentUid: arbNullableUid,
  execdVersionAllowed: fc.option(fc.string({ maxLength: 24 }), { nil: undefined }),
  executor: fc.record({
    available: fc.boolean(),
    version: arbNullableString,
    hostId: fc.oneof(fc.constant(null), arbHostId),
    pinnedGrantKids: fc.array(fc.string({ maxLength: 24 }), { maxLength: 4 }),
    callerUid: arbNullableUid,
  }),
  // Additive optional telemetry: present or absent, never an admission input.
  stagedVersion: fc.option(fc.string({ maxLength: 16 }), { nil: undefined }),
  updateError: fc.option(fc.string({ maxLength: 32 }), { nil: undefined }),
});

/**
 * Independent re-derivation of the documented posture contract (the guard's
 * spec, not its code): os enum, string arch, nullable safe-integer agentUid,
 * optional string execdVersionAllowed, and an executor with a boolean
 * available, nullable string version, HOST_ID_RE hostId, string-array
 * pinnedGrantKids and nullable safe-integer callerUid.
 */
function postureContractOracle(value: unknown): boolean {
  if (value === null || typeof value !== "object") return false;
  const posture = value as Record<string, unknown>;
  if (typeof posture.os !== "string" || !["linux", "darwin", "win32"].includes(posture.os)) {
    return false;
  }
  if (typeof posture.arch !== "string") return false;
  if (
    !(
      posture.agentUid === null ||
      (typeof posture.agentUid === "number" && Number.isSafeInteger(posture.agentUid))
    )
  ) {
    return false;
  }
  if (
    posture.execdVersionAllowed !== undefined &&
    typeof posture.execdVersionAllowed !== "string"
  ) {
    return false;
  }
  const executor = posture.executor;
  if (executor === null || typeof executor !== "object") return false;
  const exec = executor as Record<string, unknown>;
  return (
    typeof exec.available === "boolean" &&
    (exec.version === null || typeof exec.version === "string") &&
    (exec.hostId === null || (typeof exec.hostId === "string" && HOST_ID_RE.test(exec.hostId))) &&
    Array.isArray(exec.pinnedGrantKids) &&
    exec.pinnedGrantKids.every((kid) => typeof kid === "string") &&
    (exec.callerUid === null ||
      (typeof exec.callerUid === "number" && Number.isSafeInteger(exec.callerUid)))
  );
}

function basePosture(): Record<string, unknown> {
  return {
    os: "linux",
    arch: "x64",
    agentUid: 1000,
    executor: {
      available: true,
      version: "2.0.0",
      hostId: "host-0001",
      pinnedGrantKids: ["kid1"],
      callerUid: 1000,
    },
  };
}

interface Corruption {
  name: string;
  apply: (posture: Record<string, unknown>) => Record<string, unknown>;
}

/**
 * One corruption per guard clause: each breaks exactly one check while every
 * other field stays valid, so removing any single check from the guard makes
 * this list fail.
 */
const CORRUPTIONS: Corruption[] = [
  { name: "os outside the enum", apply: (p) => ({ ...p, os: "freebsd" }) },
  { name: "os wrong type", apply: (p) => ({ ...p, os: 42 }) },
  { name: "arch wrong type", apply: (p) => ({ ...p, arch: null }) },
  { name: "agentUid wrong type", apply: (p) => ({ ...p, agentUid: "1000" }) },
  { name: "agentUid fractional", apply: (p) => ({ ...p, agentUid: 1.5 }) },
  { name: "execdVersionAllowed wrong type", apply: (p) => ({ ...p, execdVersionAllowed: 42 }) },
  { name: "execdVersionAllowed null", apply: (p) => ({ ...p, execdVersionAllowed: null }) },
  { name: "executor null", apply: (p) => ({ ...p, executor: null }) },
  { name: "executor wrong type", apply: (p) => ({ ...p, executor: "x" }) },
  {
    name: "available wrong type",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), available: "yes" } }),
  },
  {
    name: "version wrong type",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), version: 7 } }),
  },
  {
    name: "hostId too short for HOST_ID_RE",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), hostId: "host_1" } }),
  },
  {
    name: "hostId outside the HOST_ID_RE alphabet",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), hostId: "host id!" } }),
  },
  {
    name: "hostId too long for HOST_ID_RE",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), hostId: "h".repeat(129) } }),
  },
  {
    name: "hostId wrong type",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), hostId: 42 } }),
  },
  {
    name: "pinnedGrantKids not an array",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), pinnedGrantKids: "kid1" } }),
  },
  {
    name: "pinnedGrantKids with a non-string item",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), pinnedGrantKids: [1] } }),
  },
  {
    name: "callerUid wrong type",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), callerUid: "1000" } }),
  },
  {
    name: "callerUid fractional",
    apply: (p) => ({ ...p, executor: { ...(p.executor as object), callerUid: 1.5 } }),
  },
];

describe("property: isValidPosture", () => {
  test("every correctly generated posture is accepted", () => {
    fc.assert(
      fc.property(arbValidPosture, (posture) => {
        expect(isValidPosture(posture)).toBe(true);
      }),
      { numRuns: 200 },
    );
  });

  test("a posture with any single guard clause broken is rejected", () => {
    // Deterministic floor: every clause is exercised at least once per run,
    // so removing any one check fails here regardless of the fuzz seed.
    for (const corruption of CORRUPTIONS) {
      expect(isValidPosture(corruption.apply(basePosture()))).toBe(false);
    }
    fc.assert(
      fc.property(fc.constantFrom(...CORRUPTIONS), (corruption) => {
        expect(isValidPosture(corruption.apply(basePosture()))).toBe(false);
      }),
      { numRuns: 200 },
    );
  });

  test("arbitrary values never throw, answer a boolean, and agree with the contract oracle", () => {
    fc.assert(
      fc.property(fc.jsonValue({ maxDepth: 4 }), (value) => {
        let result: boolean | undefined;
        expect(() => {
          result = isValidPosture(value);
        }).not.toThrow();
        expect(typeof result).toBe("boolean");
        expect(result).toBe(postureContractOracle(value));
      }),
      { numRuns: 300 },
    );
  });
});
