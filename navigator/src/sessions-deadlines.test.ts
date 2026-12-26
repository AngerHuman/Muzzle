/**
 * F05 contract test: the navigator's internal op bounds are the innermost
 * layer of the per-method deadline matrix owned by
 * `@muzzle/protocol/op-deadlines` (client/wire deadline > Hub-enforced
 * deadline > navigator bound). This pins the two owners together — a bound
 * changed here without the matrix (or vice versa) fails loudly instead of
 * drifting silently.
 */
import { describe, expect, test } from "bun:test";
import {
  OP_DEADLINE_BROWSER_OP,
  OP_DEADLINE_BROWSER_OPEN,
  OP_DEADLINE_BROWSER_SCREENSHOT,
  opClientDeadlineMs,
  opHubDeadlineMs,
} from "@muzzle/protocol/op-deadlines";
import {
  ACT_TIMEOUT_MS,
  CONTEXT_CREATE_TIMEOUT_MS,
  DOWNLOAD_STREAM_TIMEOUT_MS,
  FILL_TIMEOUT_MS,
  LAUNCH_TIMEOUT_MS,
  NAVIGATE_TIMEOUT_MS,
  SCREENSHOT_TIMEOUT_MS,
  SNAPSHOT_TIMEOUT_MS,
} from "./sessions";

describe("navigator bounds vs the op deadline matrix (F05)", () => {
  test("the launch bound is the matrix's browser.open navigatorMs, below the Hub deadline", () => {
    const openBound = OP_DEADLINE_BROWSER_OPEN.navigatorMs;
    if (openBound === undefined) throw new Error("matrix browser.open navigatorMs is missing");
    expect(LAUNCH_TIMEOUT_MS).toBe(openBound);
    expect(LAUNCH_TIMEOUT_MS).toBeLessThan(opHubDeadlineMs("browser.open"));
    expect(opHubDeadlineMs("browser.open")).toBeLessThan(opClientDeadlineMs("browser.open"));
    // Context setup during openSession shares the launch group's bound.
    expect(CONTEXT_CREATE_TIMEOUT_MS).toBeLessThanOrEqual(openBound);
  });

  test("the screenshot bound is the matrix's browser.screenshot navigatorMs", () => {
    const screenshotBound = OP_DEADLINE_BROWSER_SCREENSHOT.navigatorMs;
    if (screenshotBound === undefined) {
      throw new Error("matrix browser.screenshot navigatorMs is missing");
    }
    expect(SCREENSHOT_TIMEOUT_MS).toBe(screenshotBound);
    expect(SCREENSHOT_TIMEOUT_MS).toBeLessThan(opHubDeadlineMs("browser.screenshot"));
    expect(opHubDeadlineMs("browser.screenshot")).toBeLessThan(
      opClientDeadlineMs("browser.screenshot"),
    );
  });

  test("the 30 s op bounds fit the matrix's browser-op group navigatorMs", () => {
    const groupBound = OP_DEADLINE_BROWSER_OP.navigatorMs ?? 0;
    for (const bound of [
      SNAPSHOT_TIMEOUT_MS,
      NAVIGATE_TIMEOUT_MS,
      ACT_TIMEOUT_MS,
      FILL_TIMEOUT_MS,
      DOWNLOAD_STREAM_TIMEOUT_MS,
    ]) {
      expect(bound).toBeLessThanOrEqual(groupBound);
    }
    // Every method of the group keeps the layer ordering.
    for (const method of [
      "browser.navigate",
      "browser.act",
      "browser.snapshot",
      "browser.fill_secret",
      "browser.downloads",
      "browser.close",
      "browser.profiles.list",
      "browser.profile.delete",
    ]) {
      expect(opHubDeadlineMs(method)).toBeGreaterThan(groupBound);
      expect(opHubDeadlineMs(method)).toBeLessThan(opClientDeadlineMs(method));
    }
  });
});
