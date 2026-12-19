import { describe, expect, test } from "bun:test";
import { exclave, opLogEntry, sudoRequest } from "../../test/fixtures";
import type { OpLogEntry, SudoRequestListItem, SudoRequestRecord } from "./types";
import {
  applyHorizonPolicy,
  applyUnifiedViewFilter,
  claimsSudoRow,
  commandOf,
  compareUnified,
  countActiveFilters,
  countAdvancedFilters,
  deriveServerScope,
  displayExclaveName,
  EMPTY_FILTER_STATE,
  exclaveNamesMap,
  hasActiveFilters,
  isSudoLifecycleMethod,
  isTriageOutcome,
  isUnifiedUid,
  LOG_CATEGORIES,
  matchesUnifiedQuery,
  normalizeFilter,
  normalizeOpLog,
  normalizeSudoRequest,
  nudgesSudoRow,
  opFamily,
  opUid,
  outcomePresentation,
  parseLogCategory,
  parseOpsMethod,
  parseUnifiedOutcome,
  requestIdOf,
  secretKeyOf,
  serverScopeKey,
  sortUnifiedLogs,
  sudoOutcome,
  sudoRowSemantics,
  sudoUid,
  TRIAGE_OUTCOMES,
  tallyCategories,
  type UnifiedFilterState,
  type UnifiedLogItem,
} from "./unified-logs";

/** A complete sudo list row; a test overrides only the fields it cares about. */
function sudoRow(overrides: Partial<SudoRequestRecord> = {}): SudoRequestListItem {
  return sudoRequest(overrides);
}

function op(overrides: Partial<OpLogEntry> = {}): OpLogEntry {
  return opLogEntry({
    id: 30,
    ts: "2026-12-12T09:59:00.000Z",
    exclaveId: "ex_1",
    method: "secrets.get",
    params: '{"key":"worker_pass"}',
    status: "ok",
    ...overrides,
  });
}

describe("opFamily", () => {
  test("maps the secrets.* prefix to secrets", () => {
    expect(opFamily("secrets.list")).toBe("secrets");
    expect(opFamily("secrets.get")).toBe("secrets");
    expect(opFamily("secrets.inject")).toBe("secrets");
  });

  test("maps the sudo.* prefix to sudo, token mint included", () => {
    expect(opFamily("sudo.request")).toBe("sudo");
    expect(opFamily("sudo.status")).toBe("sudo");
    expect(opFamily("sudo.report")).toBe("sudo");
    expect(opFamily("sudo.execdDownloadToken")).toBe("sudo");
  });

  test("null, empty, update.* and foreign methods are system", () => {
    expect(opFamily(null)).toBe("system");
    expect(opFamily(undefined)).toBe("system");
    expect(opFamily("")).toBe("system");
    expect(opFamily("update.check")).toBe("system");
    expect(opFamily("update.fetch")).toBe("system");
    expect(opFamily("secrets")).toBe("system");
    expect(opFamily("future.op")).toBe("system");
  });
});

describe("isSudoLifecycleMethod", () => {
  test("names exactly the three folding RPCs", () => {
    expect(isSudoLifecycleMethod("sudo.request")).toBe(true);
    expect(isSudoLifecycleMethod("sudo.status")).toBe(true);
    expect(isSudoLifecycleMethod("sudo.report")).toBe(true);
    expect(isSudoLifecycleMethod("sudo.execdDownloadToken")).toBe(false);
    expect(isSudoLifecycleMethod("secrets.get")).toBe(false);
    expect(isSudoLifecycleMethod(null)).toBe(false);
  });
});

describe("params field extraction", () => {
  test("reads key, command and requestId from parseable params", () => {
    const entry = op({
      params: '{"key":"worker_pass","command":"systemctl","requestId":"sreq_01"}',
    });
    expect(secretKeyOf(entry)).toBe("worker_pass");
    expect(commandOf(entry)).toBe("systemctl");
    expect(requestIdOf(entry)).toBe("sreq_01");
  });

  test("a clipped payload falls back to a complete pair, never a cut value", () => {
    // Cut inside args: the key pair survived complete, the command did not.
    const entry = op({
      params: `{"key":"worker_pass","command":"curl","args":["--cookie","bb=${"x".repeat(300)}`,
      paramsTruncated: true,
    });
    expect(secretKeyOf(entry)).toBe("worker_pass");
    // Cut mid-string: no complete pair, no claim.
    const cut = op({ params: '{"key":"very_long_key_that_runs_on', paramsTruncated: true });
    expect(secretKeyOf(cut)).toBeNull();
  });

  test("absent params yield null", () => {
    expect(secretKeyOf(op({ params: null }))).toBeNull();
    expect(commandOf(op({ params: null }))).toBeNull();
    expect(requestIdOf(op({ params: null }))).toBeNull();
  });
});

describe("claimsSudoRow", () => {
  const row = sudoRow();

  test("a sudo.status op is claimed by its requestId", () => {
    const entry = op({
      method: "sudo.status",
      params: '{"requestId":"sreq_01"}',
    });
    expect(claimsSudoRow(entry, [row])).toBe(true);
  });

  test("a sudo.report op is claimed by its requestId", () => {
    const entry = op({
      method: "sudo.report",
      params: '{"requestId":"sreq_01","exitCode":0}',
    });
    expect(claimsSudoRow(entry, [row])).toBe(true);
  });

  test("an unknown requestId is not claimed — drift keeps the row visible", () => {
    const entry = op({
      method: "sudo.status",
      params: '{"requestId":"sreq_untloaded"}',
    });
    expect(claimsSudoRow(entry, [row])).toBe(false);
  });

  test("a keyless sudo.request is claimed by exclave + command within 2s", () => {
    const entry = op({
      method: "sudo.request",
      ts: "2026-12-12T09:59:01.500Z",
      params: '{"command":"systemctl","args":["restart","nginx"]}',
    });
    expect(claimsSudoRow(entry, [row])).toBe(true);
  });

  test("a keyless sudo.request outside the window or of another command is not claimed", () => {
    const far = op({
      method: "sudo.request",
      ts: "2026-12-12T10:05:00.000Z",
      params: '{"command":"systemctl"}',
    });
    expect(claimsSudoRow(far, [row])).toBe(false);
    const other = op({
      method: "sudo.request",
      ts: "2026-12-12T09:59:01.000Z",
      params: '{"command":"apt-get"}',
    });
    expect(claimsSudoRow(other, [row])).toBe(false);
  });

  test("a failed sudo.request is never claimed — the error stays visible", () => {
    const entry = op({
      method: "sudo.request",
      status: "err",
      errorCode: "posture_missing",
      params: '{"requestId":"sreq_01","command":"systemctl"}',
    });
    expect(claimsSudoRow(entry, [row])).toBe(false);
  });

  test("sudo.execdDownloadToken and non-lifecycle ops are never claimed", () => {
    expect(claimsSudoRow(op({ method: "sudo.execdDownloadToken", params: "{}" }), [row])).toBe(
      false,
    );
    expect(claimsSudoRow(op({ method: "secrets.get" }), [row])).toBe(false);
  });

  test("no loaded sudo rows means nothing is claimed", () => {
    const entry = op({ method: "sudo.status", params: '{"requestId":"sreq_01"}' });
    expect(claimsSudoRow(entry, [])).toBe(false);
  });
});

describe("normalizeOpLog", () => {
  test("a secrets op subjects the secret key with the method as subtitle", () => {
    const item = normalizeOpLog(op({ method: "secrets.inject", params: '{"key":"worker_pass"}' }));
    expect(item.uid).toBe("op:30");
    expect(item.kind).toBe("op");
    expect(item.family).toBe("secrets");
    expect(item.subject).toBe("worker_pass");
    expect(item.subtitle).toBe("secrets.inject");
    expect(item.outcome).toBe("ok");
  });

  test("a keyless secrets op subjects the method", () => {
    const item = normalizeOpLog(op({ method: "secrets.list", params: null }));
    expect(item.subject).toBe("secrets.list");
    expect(item.subtitle).toBeNull();
  });

  test("a sudo.request op subjects the command", () => {
    const item = normalizeOpLog(op({ method: "sudo.request", params: '{"command":"systemctl"}' }));
    expect(item.family).toBe("sudo");
    expect(item.subject).toBe("systemctl");
    expect(item.subtitle).toBe("sudo.request");
  });

  test("the token mint gets its own subject", () => {
    const item = normalizeOpLog(op({ method: "sudo.execdDownloadToken", params: "{}" }));
    expect(item.subject).toBe("execd download token");
    expect(item.subtitle).toBe("sudo.execdDownloadToken");
  });

  test("an unclaimed lifecycle op subjects the method and the request id", () => {
    const item = normalizeOpLog(op({ method: "sudo.status", params: '{"requestId":"sreq_01"}' }));
    expect(item.subject).toBe("sudo.status");
    expect(item.subtitle).toBe("sreq_01");
  });

  test("an err op carries the err outcome", () => {
    const item = normalizeOpLog(op({ status: "err", errorCode: "mode_forbidden" }));
    expect(item.outcome).toBe("err");
  });

  test("a system op subjects the method", () => {
    const item = normalizeOpLog(op({ method: "update.check", params: null }));
    expect(item.family).toBe("system");
    expect(item.subject).toBe("update.check");
  });
});

describe("sudoOutcome", () => {
  test("maps each lifecycle status", () => {
    expect(sudoOutcome(sudoRow({ status: "pending", exitCode: null, reportedAt: null }))).toBe(
      "pending",
    );
    expect(sudoOutcome(sudoRow({ status: "denied", exitCode: null, reportedAt: null }))).toBe(
      "denied",
    );
    expect(sudoOutcome(sudoRow({ status: "revoked", exitCode: null, reportedAt: null }))).toBe(
      "revoked",
    );
    expect(sudoOutcome(sudoRow({ status: "expired", exitCode: null, reportedAt: null }))).toBe(
      "expired",
    );
  });

  test("approved folds the report: exit 0 ok, non-zero err, signal err, unspent ok", () => {
    expect(sudoOutcome(sudoRow({ exitCode: 0 }))).toBe("ok");
    expect(sudoOutcome(sudoRow({ exitCode: 1 }))).toBe("err");
    expect(sudoOutcome(sudoRow({ exitCode: null, signal: "SIGKILL" }))).toBe("err");
    expect(
      sudoOutcome(sudoRow({ exitCode: null, signal: null, reportedAt: null, durationMs: null })),
    ).toBe("ok");
  });
});

describe("normalizeSudoRequest", () => {
  test("subjects the command with the args preview", () => {
    const item = normalizeSudoRequest(sudoRow(), "laptop");
    expect(item.uid).toBe("sudo:sreq_01");
    expect(item.kind).toBe("sudo");
    expect(item.family).toBe("sudo");
    expect(item.subject).toBe("systemctl");
    expect(item.subtitle).toBe("restart nginx");
    expect(item.exclaveName).toBe("laptop");
    expect(item.ts).toBe("2026-12-12T09:59:00.000Z");
  });

  test("a row without args carries no subtitle", () => {
    const item = normalizeSudoRequest(sudoRow({ argsCount: 0, argsPreview: "" }));
    expect(item.subtitle).toBeNull();
  });
});

describe("sortUnifiedLogs", () => {
  function item(uid: string, tsMs: number): UnifiedLogItem {
    return {
      uid,
      kind: "op",
      family: "system",
      ts: new Date(tsMs).toISOString(),
      tsMs,
      exclaveId: "ex_1",
      exclaveName: null,
      subject: uid,
      subtitle: null,
      outcome: "ok",
      durationMs: null,
    };
  }

  test("sorts newest first with a total tie-break on uid", () => {
    const sorted = sortUnifiedLogs([item("op:1", 1000), item("op:3", 3000), item("op:2", 2000)]);
    expect(sorted.map((entry) => entry.uid)).toEqual(["op:3", "op:2", "op:1"]);
    const tied = sortUnifiedLogs([item("op:1", 1000), item("op:2", 1000)]);
    expect(tied.map((entry) => entry.uid)).toEqual(["op:2", "op:1"]);
  });

  test("caps at the given ceiling, keeping the newest", () => {
    const many = Array.from({ length: 10 }, (_, index) => item(`op:${index}`, index));
    const sorted = sortUnifiedLogs(many, 5);
    expect(sorted).toHaveLength(5);
    expect(sorted[0]?.uid).toBe("op:9");
  });

  test("does not mutate the input array", () => {
    const input = [item("op:1", 1000), item("op:2", 2000)];
    sortUnifiedLogs(input);
    expect(input.map((entry) => entry.uid)).toEqual(["op:1", "op:2"]);
  });

  test("compareUnified orders by tsMs then uid descending", () => {
    expect(compareUnified(item("op:1", 2000), item("op:2", 1000))).toBeLessThan(0);
    expect(compareUnified(item("op:2", 1000), item("op:1", 1000))).toBeLessThan(0);
    expect(compareUnified(item("op:1", 1000), item("op:1", 1000))).toBe(0);
  });
});

describe("matchesUnifiedQuery", () => {
  const secret = normalizeOpLog(
    op({ method: "secrets.inject", params: '{"key":"worker_pass","command":"curl"}' }),
  );
  const sudo = normalizeSudoRequest(sudoRow(), "laptop");

  test("empty query matches everything", () => {
    expect(matchesUnifiedQuery(secret, "")).toBe(true);
    expect(matchesUnifiedQuery(secret, "   ")).toBe(true);
  });

  test("matches subject, subtitle, exclave and payload fields, case-insensitively", () => {
    expect(matchesUnifiedQuery(secret, "WORKER_PASS")).toBe(true);
    expect(matchesUnifiedQuery(secret, "secrets.inject")).toBe(true);
    expect(matchesUnifiedQuery(secret, "ex_1")).toBe(true);
    expect(matchesUnifiedQuery(secret, "curl")).toBe(true); // params text
    expect(matchesUnifiedQuery(sudo, "systemctl")).toBe(true);
    expect(matchesUnifiedQuery(sudo, "restart nginx")).toBe(true); // args preview
    expect(matchesUnifiedQuery(sudo, "sreq_01")).toBe(true); // request id
    expect(matchesUnifiedQuery(sudo, "laptop")).toBe(true); // exclave name
    expect(matchesUnifiedQuery(sudo, "reload nginx")).toBe(true); // reason
  });

  test("matches an op error code", () => {
    const failed = normalizeOpLog(op({ status: "err", errorCode: "mode_forbidden" }));
    expect(matchesUnifiedQuery(failed, "mode_forbidden")).toBe(true);
  });

  test("does not match unrelated text", () => {
    expect(matchesUnifiedQuery(secret, "nginx")).toBe(false);
    expect(matchesUnifiedQuery(sudo, "worker_pass")).toBe(false);
  });
});

describe("applyUnifiedViewFilter", () => {
  const items = [
    normalizeOpLog(op({ id: 1, method: "secrets.get", params: '{"key":"alpha"}' })),
    normalizeOpLog(op({ id: 2, method: "update.check", params: null })),
    normalizeOpLog(op({ id: 3, status: "err", errorCode: "denied", method: "secrets.get" })),
    normalizeSudoRequest(
      sudoRow({ id: "sreq_9", status: "denied", exitCode: null, reportedAt: null }),
    ),
    normalizeSudoRequest(
      sudoRow({ id: "sreq_8", status: "pending", exitCode: null, reportedAt: null }),
    ),
  ];

  test("the empty filter keeps everything", () => {
    expect(applyUnifiedViewFilter(items, EMPTY_FILTER_STATE)).toHaveLength(5);
  });

  test("family pills filter by family", () => {
    expect(
      applyUnifiedViewFilter(items, { ...EMPTY_FILTER_STATE, family: "secrets" }).map(
        (item) => item.uid,
      ),
    ).toEqual(["op:1", "op:3"]);
    expect(
      applyUnifiedViewFilter(items, { ...EMPTY_FILTER_STATE, family: "sudo" }).map(
        (item) => item.uid,
      ),
    ).toEqual(["sudo:sreq_9", "sudo:sreq_8"]);
    expect(
      applyUnifiedViewFilter(items, { ...EMPTY_FILTER_STATE, family: "system" }).map(
        (item) => item.uid,
      ),
    ).toEqual(["op:2"]);
  });

  test("the triage preset keeps err, denied and revoked across both sources", () => {
    expect(TRIAGE_OUTCOMES).toEqual(["err", "denied", "revoked"]);
    const kept = applyUnifiedViewFilter(items, { ...EMPTY_FILTER_STATE, errorsOnly: true });
    expect(kept.map((item) => item.uid)).toEqual(["op:3", "sudo:sreq_9"]);
  });

  test("the outcome select filters one outcome", () => {
    const kept = applyUnifiedViewFilter(items, { ...EMPTY_FILTER_STATE, outcome: "pending" });
    expect(kept.map((item) => item.uid)).toEqual(["sudo:sreq_8"]);
  });

  test("a method filter keeps only that op method and drops sudo rows", () => {
    const kept = applyUnifiedViewFilter(items, {
      ...EMPTY_FILTER_STATE,
      method: "secrets.get",
    });
    expect(kept.map((item) => item.uid)).toEqual(["op:1", "op:3"]);
  });

  test("search combines with the other filters", () => {
    const kept = applyUnifiedViewFilter(items, {
      ...EMPTY_FILTER_STATE,
      family: "secrets",
      q: "alpha",
    });
    expect(kept.map((item) => item.uid)).toEqual(["op:1"]);
  });
});

describe("outcomePresentation", () => {
  test("op rows read ok or err with the error code", () => {
    expect(outcomePresentation(normalizeOpLog(op()))).toEqual({
      tone: "ok",
      label: "ok",
      pulse: false,
    });
    expect(
      outcomePresentation(normalizeOpLog(op({ status: "err", errorCode: "mode_forbidden" }))),
    ).toEqual({ tone: "err", label: "err · mode_forbidden", pulse: false });
    expect(outcomePresentation(normalizeOpLog(op({ status: "err", errorCode: null })))).toEqual({
      tone: "err",
      label: "err",
      pulse: false,
    });
  });

  test("sudo rows state their lifecycle honestly", () => {
    const present = (row: SudoRequestListItem) => outcomePresentation(normalizeSudoRequest(row));
    expect(present(sudoRow({ status: "pending", exitCode: null, reportedAt: null }))).toEqual({
      tone: "warn",
      label: "pending",
      pulse: true,
    });
    expect(present(sudoRow({ status: "denied", exitCode: null, reportedAt: null }))).toEqual({
      tone: "err",
      label: "denied",
      pulse: false,
    });
    expect(present(sudoRow({ status: "revoked", exitCode: null, reportedAt: null }))).toEqual({
      tone: "err",
      label: "revoked",
      pulse: false,
    });
    expect(present(sudoRow({ status: "expired", exitCode: null, reportedAt: null }))).toEqual({
      tone: "offline",
      label: "expired",
      pulse: false,
    });
    expect(present(sudoRow({ exitCode: 0 }))).toEqual({
      tone: "ok",
      label: "approved · exit 0",
      pulse: false,
    });
    expect(present(sudoRow({ exitCode: 3 }))).toEqual({
      tone: "err",
      label: "exit 3",
      pulse: false,
    });
    expect(present(sudoRow({ exitCode: null, signal: "SIGKILL" }))).toEqual({
      tone: "warn",
      label: "SIGKILL",
      pulse: false,
    });
    // Approved but unspent: a success still in flight, not an exit 0.
    expect(
      present(sudoRow({ exitCode: null, signal: null, reportedAt: null, durationMs: null })),
    ).toEqual({ tone: "ok", label: "approved", pulse: true });
  });
});

describe("deriveServerScope", () => {
  const base = { ...EMPTY_FILTER_STATE };

  test("the default filter fetches both sources unfiltered", () => {
    const scope = deriveServerScope(base);
    expect(scope.opsInScope).toBe(true);
    expect(scope.sudoInScope).toBe(true);
    expect(scope.opsStatus).toBeNull();
    expect(scope.sudoStatus).toBeNull();
    expect(scope.sudoClientRefined).toBe(false);
  });

  test("sudo-only outcomes skip ops and query the sudo status", () => {
    for (const outcome of ["pending", "denied", "revoked", "expired"] as const) {
      const scope = deriveServerScope({ ...base, outcome });
      expect(scope.opsInScope).toBe(false);
      expect(scope.sudoInScope).toBe(true);
      expect(scope.sudoStatus).toBe(outcome);
      expect(scope.opsStatus).toBeNull();
      expect(scope.sudoClientRefined).toBe(false);
    }
  });

  test("ok routes ops status=ok and sudo status=approved", () => {
    const scope = deriveServerScope({ ...base, outcome: "ok" });
    expect(scope.opsInScope).toBe(true);
    expect(scope.opsStatus).toBe("ok");
    expect(scope.sudoStatus).toBe("approved");
    // status=approved over-fetches (it includes reported failures), so the
    // sudo half is still refined client-side over the loaded pages.
    expect(scope.sudoClientRefined).toBe(true);
  });

  test("err and the triage preset route ops status=err", () => {
    expect(deriveServerScope({ ...base, outcome: "err" }).opsStatus).toBe("err");
    expect(deriveServerScope({ ...base, errorsOnly: true }).opsStatus).toBe("err");
    // The sudo half is not representable in one status: unfiltered + client refine.
    expect(deriveServerScope({ ...base, outcome: "err" }).sudoStatus).toBeNull();
    expect(deriveServerScope({ ...base, errorsOnly: true }).sudoStatus).toBeNull();
    expect(deriveServerScope({ ...base, outcome: "err" }).sudoClientRefined).toBe(true);
    expect(deriveServerScope({ ...base, errorsOnly: true }).sudoClientRefined).toBe(true);
  });

  test("an active method filter makes the sudo source irrelevant", () => {
    const scope = deriveServerScope({ ...base, method: "sudo.request" });
    expect(scope.sudoInScope).toBe(false);
    expect(scope.sudoStatus).toBeNull();
    expect(scope.sudoClientRefined).toBe(false);
    expect(scope.opsInScope).toBe(true);
    expect(scope.method).toBe("sudo.request");
  });

  test("family and search never change the server scope", () => {
    expect(serverScopeKey(deriveServerScope({ ...base, family: "secrets" }))).toBe(
      serverScopeKey(deriveServerScope(base)),
    );
    expect(serverScopeKey(deriveServerScope({ ...base, q: "nginx" }))).toBe(
      serverScopeKey(deriveServerScope(base)),
    );
  });

  test("exclave rides the scope", () => {
    const scope = deriveServerScope({ ...base, exclaveId: "ex_9" });
    expect(scope.exclaveId).toBe("ex_9");
    expect(serverScopeKey(scope)).not.toBe(serverScopeKey(deriveServerScope(base)));
  });
});

describe("applyHorizonPolicy", () => {
  function item(uid: string, kind: "op" | "sudo", tsMs: number): UnifiedLogItem {
    return {
      uid,
      kind,
      family: kind === "sudo" ? "sudo" : "system",
      ts: new Date(tsMs).toISOString(),
      tsMs,
      exclaveId: "ex_1",
      exclaveName: null,
      subject: uid,
      subtitle: null,
      outcome: "ok",
      durationMs: null,
    };
  }

  test("no ops horizon hides nothing", () => {
    const items = [item("sudo:a", "sudo", 1000), item("op:1", "op", 2000)];
    expect(applyHorizonPolicy(items, null)).toEqual({ items, hiddenSudo: 0 });
  });

  test("sudo rows older than the oldest loaded op are hidden and counted", () => {
    const items = [
      item("op:1", "op", 5000),
      item("sudo:new", "sudo", 6000),
      item("sudo:old", "sudo", 1000),
    ];
    const policy = applyHorizonPolicy(items, 5000);
    expect(policy.items.map((entry) => entry.uid)).toEqual(["op:1", "sudo:new"]);
    expect(policy.hiddenSudo).toBe(1);
  });

  test("ops rows are never hidden by the horizon", () => {
    const items = [item("op:old", "op", 1000), item("op:new", "op", 9000)];
    const policy = applyHorizonPolicy(items, 9000);
    expect(policy.items).toHaveLength(2);
    expect(policy.hiddenSudo).toBe(0);
  });
});

describe("sudoOutcome — reported without exit code or signal", () => {
  test("a reported row with null exit and signal is unknown, not ok", () => {
    const row = sudoRow({
      exitCode: null,
      signal: null,
      reportedAt: "2026-12-12T09:59:01.000Z",
      durationMs: 100,
    });
    expect(sudoOutcome(row)).toBe("unknown");
    expect(outcomePresentation(normalizeSudoRequest(row))).toEqual({
      tone: "offline",
      label: "reported",
      pulse: false,
    });
  });

  test("an unspent approved grant stays ok and pulsing", () => {
    const row = sudoRow({ exitCode: null, signal: null, reportedAt: null, durationMs: null });
    expect(sudoOutcome(row)).toBe("ok");
    expect(outcomePresentation(normalizeSudoRequest(row)).pulse).toBe(true);
  });

  test("unknown stays out of the triage preset", () => {
    expect(TRIAGE_OUTCOMES).not.toContain("unknown");
  });
});

describe("row identity helpers", () => {
  test("opUid and sudoUid build the namespaced uids", () => {
    expect(opUid(42)).toBe("op:42");
    expect(sudoUid("sreq_01")).toBe("sudo:sreq_01");
  });

  test("isUnifiedUid accepts both namespaces and rejects malformed values", () => {
    expect(isUnifiedUid("op:42")).toBe(true);
    expect(isUnifiedUid("sudo:sreq_01")).toBe(true);
    expect(isUnifiedUid("op:")).toBe(false);
    expect(isUnifiedUid("sudo:has space")).toBe(false);
    expect(isUnifiedUid("42")).toBe(false);
    expect(isUnifiedUid(null)).toBe(false);
  });

  test("normalizeOpLog and normalizeSudoRequest use the helpers", () => {
    expect(normalizeOpLog(op({ id: 7 })).uid).toBe(opUid(7));
    expect(normalizeSudoRequest(sudoRow({ id: "sreq_7" })).uid).toBe(sudoUid("sreq_7"));
  });
});

describe("sudo method vocabulary", () => {
  test("the lifecycle methods are exactly the three folding RPCs", () => {
    expect(isSudoLifecycleMethod("sudo.request")).toBe(true);
    expect(isSudoLifecycleMethod("sudo.status")).toBe(true);
    expect(isSudoLifecycleMethod("sudo.report")).toBe(true);
    expect(isSudoLifecycleMethod("sudo.execdDownloadToken")).toBe(false);
    expect(isSudoLifecycleMethod("secrets.get")).toBe(false);
    expect(isSudoLifecycleMethod(null)).toBe(false);
  });

  test("only request and report ops nudge a sudo re-read; status polling does not", () => {
    expect(nudgesSudoRow("sudo.request")).toBe(true);
    expect(nudgesSudoRow("sudo.report")).toBe(true);
    expect(nudgesSudoRow("sudo.status")).toBe(false);
    expect(nudgesSudoRow("sudo.execdDownloadToken")).toBe(false);
    expect(nudgesSudoRow(null)).toBe(false);
  });
});

describe("normalizeFilter", () => {
  test("clears a method under the Sudo category", () => {
    const cleared = normalizeFilter({
      ...EMPTY_FILTER_STATE,
      family: "sudo",
      method: "sudo.request",
    });
    expect(cleared.method).toBe("");
    expect(cleared.family).toBe("sudo");
  });

  test("keeps a method under any other category", () => {
    const kept = normalizeFilter({
      ...EMPTY_FILTER_STATE,
      family: "secrets",
      method: "secrets.get",
    });
    expect(kept.method).toBe("secrets.get");
  });

  test("returns the same object when nothing needs clearing", () => {
    const filter = { ...EMPTY_FILTER_STATE };
    expect(normalizeFilter(filter)).toBe(filter);
  });
});

describe("category metadata and active-filter helpers", () => {
  test("LOG_CATEGORIES is the one pill list, in display order", () => {
    expect(LOG_CATEGORIES.map((category) => category.value)).toEqual([
      "all",
      "secrets",
      "sudo",
      "system",
    ]);
  });

  test("tallyCategories counts every pill from the loaded rows", () => {
    const items = [
      normalizeOpLog(op({ id: 1, method: "secrets.get" })),
      normalizeOpLog(op({ id: 2, method: "update.check" })),
      normalizeSudoRequest(sudoRow()),
    ];
    expect(tallyCategories(items)).toEqual({ all: 3, secrets: 1, sudo: 1, system: 1 });
    expect(tallyCategories([])).toEqual({ all: 0, secrets: 0, sudo: 0, system: 0 });
  });

  test("active-filter counts separate advanced controls from the whole state", () => {
    expect(countAdvancedFilters(EMPTY_FILTER_STATE)).toBe(0);
    expect(countActiveFilters(EMPTY_FILTER_STATE)).toBe(0);
    expect(hasActiveFilters(EMPTY_FILTER_STATE)).toBe(false);
    const filter: UnifiedFilterState = {
      ...EMPTY_FILTER_STATE,
      family: "sudo",
      q: "nginx",
      errorsOnly: true,
    };
    expect(countAdvancedFilters(filter)).toBe(1);
    expect(countActiveFilters(filter)).toBe(3);
    expect(hasActiveFilters(filter)).toBe(true);
  });
});

describe("vocabulary parsers (deep links)", () => {
  test("parseLogCategory drops unknown families", () => {
    expect(parseLogCategory("secrets")).toBe("secrets");
    expect(parseLogCategory("sudo")).toBe("sudo");
    expect(parseLogCategory("system")).toBe("system");
    expect(parseLogCategory("all")).toBe("all");
    expect(parseLogCategory("bogus")).toBe("all");
    expect(parseLogCategory(null)).toBe("all");
  });

  test("parseUnifiedOutcome drops unknown and non-dropdown outcomes", () => {
    expect(parseUnifiedOutcome("ok")).toBe("ok");
    expect(parseUnifiedOutcome("pending")).toBe("pending");
    // "unknown" is real but deliberately absent from the dropdown.
    expect(parseUnifiedOutcome("unknown")).toBe("");
    expect(parseUnifiedOutcome("bogus")).toBe("");
    expect(parseUnifiedOutcome(null)).toBe("");
  });

  test("parseOpsMethod accepts only the protocol catalog", () => {
    expect(parseOpsMethod("sudo.request")).toBe("sudo.request");
    expect(parseOpsMethod("secrets.get")).toBe("secrets.get");
    expect(parseOpsMethod("bogus.method")).toBe("");
    expect(parseOpsMethod(null)).toBe("");
  });
});

describe("sudoRowSemantics", () => {
  test("derives decided, reported and terminal from the lifecycle fields", () => {
    const pending = sudoRowSemantics(sudoRow({ status: "pending", reportedAt: null }));
    expect(pending.decided).toBe(false);
    expect(pending.reported).toBe(false);
    expect(pending.terminal).toBe(false);

    const denied = sudoRowSemantics(sudoRow({ status: "denied", reportedAt: null }));
    expect(denied.decided).toBe(true);
    expect(denied.terminal).toBe(true);

    const approved = sudoRowSemantics(sudoRow());
    expect(approved.decided).toBe(true);
    expect(approved.reported).toBe(true);
    expect(approved.terminal).toBe(false);
  });

  test("the report summary states the signal, the exit code, or its absence", () => {
    expect(sudoRowSemantics(sudoRow({ signal: "SIGKILL" })).reportSummary).toBe("SIGKILL");
    expect(sudoRowSemantics(sudoRow({ exitCode: 0 })).reportSummary).toBe("exit 0");
    expect(sudoRowSemantics(sudoRow({ exitCode: 3 })).reportSummary).toBe("exit 3");
    expect(sudoRowSemantics(sudoRow({ exitCode: null, signal: null })).reportSummary).toBe(
      "reported · no exit code",
    );
    // Unreported rows carry no summary, whatever their status.
    expect(
      sudoRowSemantics(sudoRow({ status: "pending", reportedAt: null, exitCode: null }))
        .reportSummary,
    ).toBeNull();
  });

  test("sudoOutcome and the presentation derive from the same descriptor", () => {
    const row = sudoRow({ exitCode: null, signal: null, reportedAt: null, durationMs: null });
    const semantics = sudoRowSemantics(row);
    expect(sudoOutcome(row)).toBe(semantics.outcome);
    expect(outcomePresentation(normalizeSudoRequest(row))).toEqual({
      tone: semantics.tone,
      label: semantics.label,
      pulse: semantics.pulse,
    });
  });
});

describe("isTriageOutcome", () => {
  test("matches the triage preset exactly", () => {
    expect(isTriageOutcome("err")).toBe(true);
    expect(isTriageOutcome("denied")).toBe(true);
    expect(isTriageOutcome("revoked")).toBe(true);
    expect(isTriageOutcome("ok")).toBe(false);
    expect(isTriageOutcome("pending")).toBe(false);
    expect(isTriageOutcome("unknown")).toBe(false);
    expect(isTriageOutcome("expired")).toBe(false);
  });
});

describe("exclave name resolution", () => {
  test("exclaveNamesMap builds the fleet id → name map", () => {
    const names = exclaveNamesMap([exclave(), exclave({ id: "ex_2", name: "drone" })]);
    expect(names.get("ex_1")).toBe("laptop");
    expect(names.get("ex_2")).toBe("drone");
    expect(exclaveNamesMap(null).size).toBe(0);
  });

  test("displayExclaveName prefers the row's own name, then the fleet, then the fallback", () => {
    const names = exclaveNamesMap([exclave()]);
    const withName = normalizeOpLog(op({ exclaveName: "laptop" }));
    expect(displayExclaveName(withName, names)).toBe("laptop");
    const withoutName = normalizeSudoRequest(sudoRow(), null);
    expect(displayExclaveName(withoutName, names)).toBe("laptop");
    expect(displayExclaveName(withoutName, new Map())).toBe("deleted exclave");
  });
});
