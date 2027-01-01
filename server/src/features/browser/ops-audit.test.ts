/**
 * Unit tests for the browser ops audit policy (ops-audit.ts): the 0.9.13
 * BrowserResultObservation telemetry merged into ops_log audit rows
 * (nested snapshot/screenshot metadata objects, act isBatched/batchLen),
 * the sanitization invariants (never snapshot text, imageBase64, URLs,
 * action strings, refs, coordinates, keys or secrets) and the
 * OPS_PARAMS_BYTES=4096 size budget. The full-stack wiring (handlers
 * attaching the observations) is covered by server/test/browser-ops.test.ts.
 */

import { describe, expect, test } from "bun:test";
import { OPS_PARAMS_BYTES } from "@muzzle/protocol/admin";
import { MAX_BATCH_ACTIONS } from "@muzzle/protocol/browser-dto";
import type { MediaArtifactDescriptor } from "@muzzle/protocol/egress-policy";
import type { OpAuditContext, OpAuditRow, OpOutcome } from "../../core/ops";
import {
  ArtifactObservation,
  BrowserAuditPolicy,
  BrowserResultObservation,
  TakeoverRequestObservation,
} from "./ops-audit";

const EXCLAVE_ID = "ex_ops-audit-1";
const SESSION_ID = "bs_ops-audit-1";

function makeCtx(
  method: string,
  params: unknown,
  outcome: Partial<OpOutcome> = {},
): OpAuditContext {
  return {
    exclaveId: EXCLAVE_ID,
    sessionId: "hub-sess-1",
    method,
    opId: 1,
    params,
    outcome: { status: "ok", errorCode: null, ...outcome },
    startedAt: performance.now(),
  };
}

function runPolicy(ctx: OpAuditContext): OpAuditRow {
  const rows = new BrowserAuditPolicy(null).onOp(ctx);
  expect(rows).toHaveLength(1);
  const row = rows[0];
  if (row === undefined) throw new Error("no audit row");
  return row;
}

function rowParams(row: OpAuditRow): Record<string, unknown> {
  expect(typeof row.params).toBe("object");
  return row.params as Record<string, unknown>;
}

describe("BrowserResultObservation metadata shape (0.9.13)", () => {
  test("nested snapshot and screenshot objects carry metadata only", () => {
    const observation = new BrowserResultObservation(
      { attached: true, bytes: 123, modeEffective: "compact", delivery: "inline" },
      { attached: false, omitted: "sensitive_page", delivery: "inline" },
    );
    expect(observation.metadata()).toEqual({
      snapshot: { attached: true, bytes: 123, modeEffective: "compact", delivery: "inline" },
      screenshot: {
        screenshotAttached: false,
        screenshotOmitted: "sensitive_page",
        delivery: "inline",
      },
    });
  });

  test("optional fields are omitted, not undefined; the unchanged marker is preserved", () => {
    const observation = new BrowserResultObservation(
      { attached: false, omitted: "snapshot_too_large", delivery: "standalone" },
      { attached: false, unchanged: true, delivery: "inline" },
    );
    expect(observation.metadata()).toEqual({
      snapshot: {
        attached: false,
        omitted: "snapshot_too_large",
        delivery: "standalone",
      },
      screenshot: { screenshotAttached: false, screenshotUnchanged: true, delivery: "inline" },
    });
  });

  test("an empty observation merges nothing", () => {
    expect(new BrowserResultObservation().metadata()).toEqual({});
  });

  test("a 0.9.21 diff modeEffective rides the observation metadata unchanged", () => {
    const observation = new BrowserResultObservation({
      attached: true,
      bytes: 42,
      modeEffective: "diff",
      delivery: "inline",
    });
    expect(observation.metadata()).toEqual({
      snapshot: { attached: true, bytes: 42, modeEffective: "diff", delivery: "inline" },
    });
  });
});

describe("browser.navigate audit rows (0.9.13)", () => {
  test("merges the observation metadata into the ordinary row params", () => {
    const raw = {
      sessionId: SESSION_ID,
      url: "https://example.com/",
      includeSnapshot: true,
      snapshotMode: "compact",
      includeScreenshot: true,
    };
    const row = runPolicy(
      makeCtx("browser.navigate", raw, {
        audit: new BrowserResultObservation(
          { attached: true, bytes: 42, modeEffective: "compact", delivery: "inline" },
          { attached: true, bytes: 9, delivery: "inline" },
        ),
      }),
    );
    expect(rowParams(row)).toEqual({
      ...raw,
      snapshot: { attached: true, bytes: 42, modeEffective: "compact", delivery: "inline" },
      screenshot: { screenshotAttached: true, screenshotBytes: 9, delivery: "inline" },
    });
  });

  test("without an observation the ordinary row is unchanged", () => {
    const raw = { sessionId: SESSION_ID, url: "https://example.com/" };
    const row = runPolicy(makeCtx("browser.navigate", raw));
    expect(row.params).toEqual(raw);
  });
});

describe("browser.act audit rows (0.9.13)", () => {
  test("a single action records isBatched=false/batchLen=1 and never content fields", () => {
    const row = runPolicy(
      makeCtx("browser.act", {
        sessionId: SESSION_ID,
        action: "type",
        ref: "e7",
        text: "typed-s3cret-value",
      }),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      action: "type",
      isBatched: false,
      batchLen: 1,
    });
    const serialized = JSON.stringify(row.params);
    expect(serialized).not.toContain("typed-s3cret-value");
    expect(serialized).not.toContain("e7");
  });

  test("a batch records isBatched=true/batchLen and the capped action names", () => {
    const row = runPolicy(
      makeCtx("browser.act", {
        sessionId: SESSION_ID,
        actions: [
          { action: "click", ref: "e1" },
          { action: "fill", ref: "e2", text: "batch-s3cret-value" },
          { action: "press", ref: "e3", key: "Enter" },
        ],
      }),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      actions: ["click", "fill", "press"],
      actionCount: 3,
      isBatched: true,
      batchLen: 3,
    });
    const serialized = JSON.stringify(row.params);
    expect(serialized).not.toContain("batch-s3cret-value");
    expect(serialized).not.toContain("Enter");
  });

  test("an oversized rejected batch caps batchLen at the protocol limit", () => {
    const actions = Array.from({ length: 100 }, () => ({ action: "click", ref: "e1" }));
    const row = runPolicy(
      makeCtx(
        "browser.act",
        { sessionId: SESSION_ID, actions },
        { status: "err", errorCode: "bad_request" },
      ),
    );
    const params = rowParams(row);
    expect(params.isBatched).toBe(true);
    expect(params.batchLen).toBe(MAX_BATCH_ACTIONS);
    expect(params.actionCount).toBe(100);
    expect(params.actions).toEqual(Array.from({ length: MAX_BATCH_ACTIONS }, () => "click"));
  });

  test("merges the result observation alongside the batch telemetry", () => {
    const row = runPolicy(
      makeCtx(
        "browser.act",
        {
          sessionId: SESSION_ID,
          action: "click",
          ref: "e1",
          includeSnapshot: true,
          includeScreenshot: true,
        },
        {
          audit: new BrowserResultObservation(
            {
              attached: false,
              omitted: "snapshot_too_large",
              modeEffective: "full",
              delivery: "inline",
            },
            { attached: true, bytes: 9, delivery: "inline" },
          ),
        },
      ),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      action: "click",
      includeSnapshot: true,
      includeScreenshot: true,
      isBatched: false,
      batchLen: 1,
      snapshot: {
        attached: false,
        omitted: "snapshot_too_large",
        modeEffective: "full",
        delivery: "inline",
      },
      screenshot: { screenshotAttached: true, screenshotBytes: 9, delivery: "inline" },
    });
  });

  test("an error row keeps isBatched/batchLen, adds no result objects, never echoes raw content", () => {
    const row = runPolicy(
      makeCtx(
        "browser.act",
        {
          sessionId: SESSION_ID,
          action: "click",
          bogus: "arbitrary-s3cret-payload",
          x: 350,
          y: 175,
        },
        { status: "err", errorCode: "bad_request" },
      ),
    );
    const params = rowParams(row);
    expect(params).toEqual({
      sessionId: SESSION_ID,
      action: "click",
      isBatched: false,
      batchLen: 1,
    });
    expect(params.snapshot).toBeUndefined();
    expect(params.screenshot).toBeUndefined();
    const serialized = JSON.stringify(row.params);
    expect(serialized).not.toContain("arbitrary-s3cret-payload");
    expect(serialized).not.toContain("bogus");
    expect(serialized).not.toContain("350");
  });
});

describe("browser.act drag audit rows (0.9.19)", () => {
  test("a drag row records the action name only — from/to refs, coordinates and steps never appear", () => {
    const row = runPolicy(
      makeCtx("browser.act", {
        sessionId: SESSION_ID,
        action: "drag",
        from: { ref: "e77" },
        to: { x: 353, y: 179 },
        steps: 13,
      }),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      action: "drag",
      isBatched: false,
      batchLen: 1,
    });
    const serialized = JSON.stringify(row.params);
    // The nested endpoint refs, the coordinates and the steps hint are
    // content — none of them may reach the log row.
    expect(serialized).not.toContain("e77");
    expect(serialized).not.toContain("353");
    expect(serialized).not.toContain("179");
    expect(serialized).not.toContain("steps");
    expect(serialized).not.toContain("from");
    expect(serialized).not.toContain("to");
    const params = rowParams(row);
    expect(params.from).toBeUndefined();
    expect(params.to).toBeUndefined();
    expect(params.steps).toBeUndefined();
  });

  test("a rejected drag call with arbitrary endpoint payloads records a sanitized row", () => {
    const row = runPolicy(
      makeCtx(
        "browser.act",
        {
          sessionId: SESSION_ID,
          action: "drag",
          from: { ref: "e77", bogus: "arbitrary-s3cret-payload" },
          to: { x: 353, y: 179 },
          steps: 9999,
        },
        { status: "err", errorCode: "bad_request" },
      ),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      action: "drag",
      isBatched: false,
      batchLen: 1,
    });
    const serialized = JSON.stringify(row.params);
    expect(serialized).not.toContain("arbitrary-s3cret-payload");
    expect(serialized).not.toContain("bogus");
    expect(serialized).not.toContain("e77");
    expect(serialized).not.toContain("9999");
  });

  test("a batched drag item's endpoints never appear in the row", () => {
    const row = runPolicy(
      makeCtx("browser.act", {
        sessionId: SESSION_ID,
        actions: [
          { action: "drag", from: { ref: "e77" }, to: { x: 353, y: 179 }, steps: 13 },
          { action: "click", ref: "e1" },
        ],
      }),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      actions: ["drag", "click"],
      actionCount: 2,
      isBatched: true,
      batchLen: 2,
    });
    const serialized = JSON.stringify(row.params);
    expect(serialized).not.toContain("e77");
    expect(serialized).not.toContain("353");
    expect(serialized).not.toContain("179");
  });
});

describe("browser.reload audit rows (0.9.19)", () => {
  test("records only the whitelisted flags — never raw params, URLs or arbitrary keys", () => {
    const row = runPolicy(
      makeCtx("browser.reload", {
        sessionId: SESSION_ID,
        waitUntil: "domcontentloaded",
        includeSnapshot: true,
        snapshotMode: "compact",
        includeScreenshot: true,
        url: "https://evil.example/",
        bogus: "arbitrary-s3cret-payload",
      }),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      waitUntil: "domcontentloaded",
      includeSnapshot: true,
      snapshotMode: "compact",
      includeScreenshot: true,
    });
    const serialized = JSON.stringify(row.params);
    expect(serialized).not.toContain("evil.example");
    expect(serialized).not.toContain("arbitrary-s3cret-payload");
    expect(serialized).not.toContain("bogus");
    expect(serialized).not.toContain("url");
  });

  test("merges the result observation metadata (never snapshot text or imageBase64)", () => {
    const row = runPolicy(
      makeCtx(
        "browser.reload",
        { sessionId: SESSION_ID, includeSnapshot: true, includeScreenshot: true },
        {
          audit: new BrowserResultObservation(
            { attached: true, bytes: 42, modeEffective: "full", delivery: "inline" },
            { attached: false, omitted: "sensitive_page", delivery: "inline" },
          ),
        },
      ),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      includeSnapshot: true,
      includeScreenshot: true,
      snapshot: { attached: true, bytes: 42, modeEffective: "full", delivery: "inline" },
      screenshot: {
        screenshotAttached: false,
        screenshotOmitted: "sensitive_page",
        delivery: "inline",
      },
    });
  });

  test("an error row stays sanitized and a malformed sessionId is never echoed", () => {
    const maliciousId = "not a valid id: secret-value";
    const row = runPolicy(
      makeCtx(
        "browser.reload",
        { sessionId: maliciousId, waitUntil: "networkidle", includeSnapshot: "yes" },
        { status: "err", errorCode: "bad_request" },
      ),
    );
    // The invalid waitUntil / non-boolean includeSnapshot are omitted; the
    // malformed sessionId is not echoed.
    expect(rowParams(row)).toEqual({});
    const serialized = JSON.stringify(row.params);
    expect(serialized).not.toContain(maliciousId);
    expect(serialized).not.toContain("secret-value");
    expect(serialized).not.toContain("networkidle");
  });
});

describe("browser.snapshot audit rows (0.9.13)", () => {
  test("a success row merges the standalone observation", () => {
    const row = runPolicy(
      makeCtx(
        "browser.snapshot",
        { sessionId: SESSION_ID, mode: "compact", maxDepth: 4 },
        {
          audit: new BrowserResultObservation({
            attached: true,
            bytes: 42,
            modeEffective: "compact",
            delivery: "standalone",
          }),
        },
      ),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      mode: "compact",
      maxDepth: 4,
      snapshot: {
        attached: true,
        bytes: 42,
        modeEffective: "compact",
        delivery: "standalone",
      },
    });
  });

  test("an error row still records a safe modeEffective derived from the raw params", () => {
    const withMode = runPolicy(
      makeCtx(
        "browser.snapshot",
        { sessionId: SESSION_ID, mode: "interactive" },
        { status: "err", errorCode: "snapshot_too_large" },
      ),
    );
    expect(rowParams(withMode)).toEqual({
      sessionId: SESSION_ID,
      mode: "interactive",
      snapshot: { attached: false, modeEffective: "interactive", delivery: "standalone" },
    });
    // No mode passed: the "full" default would have applied.
    const noMode = runPolicy(
      makeCtx(
        "browser.snapshot",
        { sessionId: SESSION_ID },
        { status: "err", errorCode: "session_not_found" },
      ),
    );
    expect(rowParams(noMode)).toEqual({
      sessionId: SESSION_ID,
      snapshot: { attached: false, modeEffective: "full", delivery: "standalone" },
    });
  });

  test("an invalid raw mode yields no modeEffective; a malformed sessionId is never echoed", () => {
    const invalidMode = runPolicy(
      makeCtx(
        "browser.snapshot",
        { sessionId: SESSION_ID, mode: "huge" },
        { status: "err", errorCode: "bad_request" },
      ),
    );
    expect(rowParams(invalidMode)).toEqual({
      sessionId: SESSION_ID,
      snapshot: { attached: false, delivery: "standalone" },
    });
    // A present but NON-STRING mode is malformed too — no "full" default is
    // derivable (only an entirely absent mode key implies the default).
    for (const malformedMode of [123, null, true, { mode: "compact" }]) {
      const nonString = runPolicy(
        makeCtx(
          "browser.snapshot",
          { sessionId: SESSION_ID, mode: malformedMode },
          { status: "err", errorCode: "bad_request" },
        ),
      );
      expect(rowParams(nonString)).toEqual({
        sessionId: SESSION_ID,
        snapshot: { attached: false, delivery: "standalone" },
      });
    }
    const maliciousId = "not a valid id: secret-value";
    const malformed = runPolicy(
      makeCtx(
        "browser.snapshot",
        { sessionId: maliciousId },
        { status: "err", errorCode: "bad_request" },
      ),
    );
    expect(rowParams(malformed)).toEqual({
      snapshot: { attached: false, modeEffective: "full", delivery: "standalone" },
    });
    expect(JSON.stringify(malformed.params)).not.toContain(maliciousId);
    expect(JSON.stringify(malformed.params)).not.toContain("secret-value");
  });
});

describe("leakage and size invariants (0.9.13)", () => {
  test("sentinel content never reaches the serialized audit params", () => {
    const sentinelSnapshotText = '- heading "S3cret-Sentinel"\n- textbox "user" [ref=e99]';
    const sentinelBase64 = Buffer.from("fake-jpeg-s3cret").toString("base64");
    const row = runPolicy(
      makeCtx(
        "browser.act",
        {
          sessionId: SESSION_ID,
          action: "fill",
          ref: "e99",
          text: "S3cret-Sentinel",
          key: "S3cretKey",
          x: 350,
          y: 175,
          includeSnapshot: true,
          includeScreenshot: true,
        },
        {
          audit: new BrowserResultObservation(
            {
              attached: true,
              bytes: Buffer.byteLength(sentinelSnapshotText, "utf8"),
              modeEffective: "full",
              delivery: "inline",
            },
            { attached: true, bytes: 9, delivery: "inline" },
          ),
        },
      ),
    );
    const serialized = JSON.stringify(row.params);
    for (const sentinel of [
      sentinelSnapshotText,
      "S3cret-Sentinel",
      "S3cretKey",
      sentinelBase64,
      "imageBase64",
      "e99",
      "heading",
      "textbox",
    ]) {
      expect(serialized).not.toContain(sentinel);
    }
    expect(serialized).not.toContain("350");
    expect(serialized).not.toContain("175");
  });

  test("audit params stay well under OPS_PARAMS_BYTES and never truncate", () => {
    const row = runPolicy(
      makeCtx(
        "browser.act",
        {
          sessionId: SESSION_ID,
          actions: Array.from({ length: MAX_BATCH_ACTIONS }, (_, i) => ({
            action: "click",
            ref: `e${i}`,
          })),
          includeSnapshot: true,
          includeScreenshot: true,
        },
        {
          audit: new BrowserResultObservation(
            { attached: true, bytes: 100_000, modeEffective: "compact", delivery: "inline" },
            { attached: true, bytes: 96_000, delivery: "inline" },
          ),
        },
      ),
    );
    // Well under the 4096-byte cap, so the logs repository never truncates
    // the row (params_truncated stays false — verified end-to-end through
    // SQL in server/test/browser-ops.test.ts).
    const serialized = JSON.stringify(row.params);
    expect(Buffer.byteLength(serialized, "utf8")).toBeLessThan(OPS_PARAMS_BYTES / 2);
  });
});

describe("artifact observation path (unchanged by 0.9.13)", () => {
  const descriptor: MediaArtifactDescriptor = {
    artifactId: "a".repeat(32),
    mimeType: "image/jpeg",
    byteLength: 9,
    sha256: "b".repeat(64),
    expiresAt: 1_700_000_000_000,
  };

  test("browser.screenshot still records the descriptor metadata under the artifact key", () => {
    const row = runPolicy(
      makeCtx(
        "browser.screenshot",
        { sessionId: SESSION_ID },
        { audit: new ArtifactObservation(descriptor, "artifact") },
      ),
    );
    expect(rowParams(row)).toEqual({
      sessionId: SESSION_ID,
      artifact: {
        artifactId: descriptor.artifactId,
        mimeType: descriptor.mimeType,
        byteLength: descriptor.byteLength,
        sha256: descriptor.sha256,
        expiresAt: descriptor.expiresAt,
      },
    });
  });

  test("a stray artifact observation never leaks into another method's row", () => {
    const raw = { sessionId: SESSION_ID, url: "https://example.com/" };
    const row = runPolicy(
      makeCtx("browser.navigate", raw, {
        audit: new ArtifactObservation(descriptor, "artifact"),
      }),
    );
    expect(row.params).toEqual(raw);
  });
});

// ---------------------------------------------------------------------------
// HITP Phase 1 PR 3: the browser.request_takeover audit whitelist.
// ---------------------------------------------------------------------------

describe("browser.request_takeover audit whitelist (HITP PR 3)", () => {
  test("records sessionId, the bounded reason and the operation id — nothing else", () => {
    const ctx = makeCtx(
      "browser.request_takeover",
      { sessionId: SESSION_ID, reason: "please solve the captcha" },
      {
        status: "ok",
        audit: new TakeoverRequestObservation(`op_${"a".repeat(48)}`),
      },
    );
    const params = rowParams(runPolicy(ctx));
    expect(params).toEqual({
      sessionId: SESSION_ID,
      reason: "please solve the captcha",
      operationId: `op_${"a".repeat(48)}`,
    });
  });

  test("a rejected request never echoes arbitrary keys or oversized/malformed values", () => {
    const ctx = makeCtx(
      "browser.request_takeover",
      {
        sessionId: "not-a-valid-session-id!",
        reason: "x".repeat(500),
        secret: "SENTINEL-never-log-this",
        nested: { input: "SENTINEL" },
      },
      { status: "err", errorCode: "bad_request" },
    );
    const params = rowParams(runPolicy(ctx));
    // The malformed session id and the oversized reason are dropped; the
    // arbitrary keys never ride the row — the sanitized params are empty.
    expect(params).toEqual({});
    expect(JSON.stringify(params)).not.toContain("SENTINEL");
  });

  test("an error row without the observation records only the whitelisted params", () => {
    const ctx = makeCtx(
      "browser.request_takeover",
      { sessionId: SESSION_ID, reason: "help" },
      { status: "err", errorCode: "takeover_active" },
    );
    const params = rowParams(runPolicy(ctx));
    expect(params).toEqual({ sessionId: SESSION_ID, reason: "help" });
  });
});
