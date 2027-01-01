import { describe, expect, test } from "bun:test";
import {
  isRetryableOp,
  OP_DEADLINE_BROWSER_OP,
  OP_DEADLINE_BROWSER_OPEN,
  OP_DEADLINE_BROWSER_REQUEST_TAKEOVER,
  OP_DEADLINE_BROWSER_SCREENSHOT,
  OP_DEADLINE_DEFAULT,
  OP_DEADLINE_MATRIX,
  OP_DEADLINE_OPERATIONS_CLAIM,
  OP_DEADLINE_OPERATIONS_WAIT,
  OP_DEADLINE_UPDATE_FETCH,
  opClientDeadlineMs,
  opDeadlineSpec,
  opHubDeadlineMs,
} from "./op-deadlines";
import { OPS_METHOD_NAMES } from "./vocabulary";

describe("op deadline matrix", () => {
  test("the Hub deadline is strictly below the client deadline for every method", () => {
    for (const method of OPS_METHOD_NAMES) {
      expect(opHubDeadlineMs(method)).toBeLessThan(opClientDeadlineMs(method));
    }
    // Unknown methods take the default group, which obeys the same ordering.
    expect(opHubDeadlineMs("some.unknown")).toBeLessThan(opClientDeadlineMs("some.unknown"));
  });

  test("the Hub deadline sits above the navigator bound where one exists", () => {
    for (const spec of Object.values(OP_DEADLINE_MATRIX)) {
      if (spec.navigatorMs === undefined) continue;
      expect(spec.hubMs).toBeGreaterThan(spec.navigatorMs);
      expect(spec.clientMs).toBeGreaterThan(spec.hubMs);
    }
  });

  test("browser.open keeps the documented layer ordering (180s > 170s > 150s config > 120s launch)", () => {
    expect(opClientDeadlineMs("browser.open")).toBe(180_000);
    expect(opHubDeadlineMs("browser.open")).toBe(170_000);
    expect(OP_DEADLINE_BROWSER_OPEN.navigatorMs).toBe(120_000);
    // The Hub's own openSession wait (config browserOpenReadyTimeoutMs,
    // default 150 s) must fit inside the Hub op deadline with margin.
    expect(opHubDeadlineMs("browser.open")).toBeGreaterThanOrEqual(150_000 + 20_000);
  });

  test("browser.screenshot is 70s client / 65s Hub over the 60s navigator bound", () => {
    expect(opClientDeadlineMs("browser.screenshot")).toBe(70_000);
    expect(opHubDeadlineMs("browser.screenshot")).toBe(65_000);
    expect(OP_DEADLINE_BROWSER_SCREENSHOT.navigatorMs).toBe(60_000);
  });

  test("the other browser ops are 40s client / 35s Hub over the 30s navigator bound", () => {
    for (const method of [
      "browser.navigate",
      "browser.reload",
      "browser.act",
      "browser.snapshot",
      "browser.fill_secret",
      "browser.downloads",
      "browser.close",
      "browser.profiles.list",
      "browser.profile.delete",
    ]) {
      expect(opClientDeadlineMs(method)).toBe(40_000);
      expect(opHubDeadlineMs(method)).toBe(35_000);
      expect(opDeadlineSpec(method).navigatorMs).toBe(30_000);
    }
    expect(OP_DEADLINE_BROWSER_OP.clientMs).toBe(40_000);
  });

  test("browser.request_takeover is Hub-local: 30s client / 25s Hub, no navigator bound", () => {
    // HITP Phase 1 PR 3: the takeover request is a synchronous Hub-side
    // dispatch plus one operations-row insert — no navigator I/O — so it
    // takes the update.fetch shape, NOT the navigator-driven browser-op
    // group, and never the accidental 10s/9s default.
    expect(opClientDeadlineMs("browser.request_takeover")).toBe(30_000);
    expect(opHubDeadlineMs("browser.request_takeover")).toBe(25_000);
    expect(opDeadlineSpec("browser.request_takeover").navigatorMs).toBeUndefined();
    expect(OP_DEADLINE_BROWSER_REQUEST_TAKEOVER).toEqual({ clientMs: 30_000, hubMs: 25_000 });
    expect(opDeadlineSpec("browser.request_takeover")).not.toEqual(OP_DEADLINE_BROWSER_OP);
    expect(opDeadlineSpec("browser.request_takeover")).not.toEqual(OP_DEADLINE_DEFAULT);
  });

  test("update.fetch is 30s client / 25s Hub with no navigator bound", () => {
    expect(opClientDeadlineMs("update.fetch")).toBe(30_000);
    expect(opHubDeadlineMs("update.fetch")).toBe(25_000);
    expect(OP_DEADLINE_UPDATE_FETCH.navigatorMs).toBeUndefined();
  });

  test("operations.wait is 30s client / 25s Hub (bounded long-poll slice)", () => {
    expect(opClientDeadlineMs("operations.wait")).toBe(30_000);
    expect(opHubDeadlineMs("operations.wait")).toBe(25_000);
    expect(OP_DEADLINE_OPERATIONS_WAIT).toEqual({ clientMs: 30_000, hubMs: 25_000 });
  });

  test("operations.claim is 40s client / 35s Hub, above the browser-op group", () => {
    expect(opClientDeadlineMs("operations.claim")).toBe(40_000);
    expect(opHubDeadlineMs("operations.claim")).toBe(35_000);
    expect(OP_DEADLINE_OPERATIONS_CLAIM).toEqual({ clientMs: 40_000, hubMs: 35_000 });
    expect(opHubDeadlineMs("operations.claim")).toBeGreaterThanOrEqual(
      OP_DEADLINE_BROWSER_OP.hubMs,
    );
  });

  test("operations.get and operations.cancel take the default group", () => {
    expect(opClientDeadlineMs("operations.get")).toBe(OP_DEADLINE_DEFAULT.clientMs);
    expect(opHubDeadlineMs("operations.get")).toBe(OP_DEADLINE_DEFAULT.hubMs);
    expect(opClientDeadlineMs("operations.cancel")).toBe(OP_DEADLINE_DEFAULT.clientMs);
    expect(opHubDeadlineMs("operations.cancel")).toBe(OP_DEADLINE_DEFAULT.hubMs);
  });

  test("unlisted methods take the 10s client / 9s Hub default", () => {
    expect(opClientDeadlineMs("secrets.list")).toBe(OP_DEADLINE_DEFAULT.clientMs);
    expect(opClientDeadlineMs("secrets.list")).toBe(10_000);
    expect(opHubDeadlineMs("secrets.get")).toBe(9_000);
    expect(opClientDeadlineMs("totally.unknown")).toBe(10_000);
  });

  test("every catalog method resolves to a spec (no method is left unbounded)", () => {
    for (const method of OPS_METHOD_NAMES) {
      const spec = opDeadlineSpec(method);
      expect(spec.clientMs).toBeGreaterThan(0);
      expect(spec.hubMs).toBeGreaterThan(0);
    }
  });

  test("the browser-op group is derived from the catalog (SSOT-15)", () => {
    // Every browser.* method except the ones with explicit specs (open,
    // screenshot and the Hub-local request_takeover) takes the shared
    // browser-op group — derived from OPS_METHOD_NAMES, so a newly cataloged
    // browser method cannot silently fall back to the default group.
    const browserMethods = OPS_METHOD_NAMES.filter((name) => name.startsWith("browser."));
    expect(browserMethods.length).toBeGreaterThan(2);
    for (const method of browserMethods) {
      if (
        method === "browser.open" ||
        method === "browser.screenshot" ||
        method === "browser.request_takeover"
      ) {
        continue;
      }
      expect(opDeadlineSpec(method)).toEqual(OP_DEADLINE_BROWSER_OP);
    }
    // The explicit specs stay separate from the group.
    expect(opDeadlineSpec("browser.open")).toEqual(OP_DEADLINE_BROWSER_OPEN);
    expect(opDeadlineSpec("browser.screenshot")).toEqual(OP_DEADLINE_BROWSER_SCREENSHOT);
    expect(opDeadlineSpec("browser.request_takeover")).toEqual(
      OP_DEADLINE_BROWSER_REQUEST_TAKEOVER,
    );
    expect(opDeadlineSpec("browser.open")).not.toEqual(OP_DEADLINE_BROWSER_OP);
  });
});

describe("isRetryableOp", () => {
  test("safe idempotent/read-only methods are retryable", () => {
    for (const method of [
      "secrets.list",
      "secrets.get",
      "update.check",
      "update.fetch",
      "browser.snapshot",
      "browser.screenshot",
      "browser.downloads",
      "browser.profiles.list",
      "browser.close",
      "browser.request_takeover",
      "operations.get",
      "operations.wait",
    ]) {
      expect(isRetryableOp(method)).toBe(true);
    }
  });

  test("non-idempotent methods are never auto-retried", () => {
    for (const method of [
      "secrets.inject",
      "sudo.request",
      "sudo.report",
      "sudo.execdDownloadToken",
      "browser.open",
      "browser.navigate",
      "browser.reload",
      "browser.act",
      "browser.fill_secret",
      "browser.profile.delete",
      "operations.claim",
      "operations.cancel",
    ]) {
      expect(isRetryableOp(method)).toBe(false);
    }
  });

  test("unknown methods fail closed: not retryable", () => {
    expect(isRetryableOp("some.unknown")).toBe(false);
    expect(isRetryableOp("")).toBe(false);
  });

  test("the retryable set is a subset of the catalog (no typos drift)", () => {
    // Every retryable method must be a real catalog method; a typo'd entry
    // would silently classify a real method as non-retryable.
    const retryable = [
      "secrets.list",
      "secrets.get",
      "update.check",
      "update.fetch",
      "browser.snapshot",
      "browser.screenshot",
      "browser.downloads",
      "browser.profiles.list",
      "browser.close",
      "browser.request_takeover",
      "operations.get",
      "operations.wait",
    ] as const;
    for (const method of retryable) {
      expect(OPS_METHOD_NAMES).toContain(method);
    }
  });
});
