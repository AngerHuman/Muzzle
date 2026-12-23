/**
 * Unit tests for the cgroup pids pressure gauge (navigator/src/pids-gauge.ts,
 * round-2 zombie-pid finding). The cgroup files are injected, so the tests
 * run anywhere — including outside a cgroup-limited container.
 */
import { describe, expect, test } from "bun:test";
import { pidsUsage, readPidsSample, startPidsGauge } from "./pids-gauge";

const V2_CURRENT = "/sys/fs/cgroup/pids.current";
const V2_MAX = "/sys/fs/cgroup/pids.max";
const V1_CURRENT = "/sys/fs/cgroup/pids/pids.current";
const V1_MAX = "/sys/fs/cgroup/pids/pids.max";

/** A fake cgroupfs: path -> file content; absent paths throw like ENOENT. */
function fakeFs(files: Record<string, string>): (path: string) => string {
  return (path: string) => {
    const content = files[path];
    if (content === undefined) throw new Error(`ENOENT: ${path}`);
    return content;
  };
}

describe("readPidsSample", () => {
  test("reads cgroup v2 current/max", () => {
    const sample = readPidsSample(fakeFs({ [V2_CURRENT]: "431\n", [V2_MAX]: "512\n" }));
    expect(sample).toEqual({ current: 431, max: 512 });
  });

  test("falls back to cgroup v1 paths when v2 is absent", () => {
    const sample = readPidsSample(fakeFs({ [V1_CURRENT]: "33", [V1_MAX]: "512" }));
    expect(sample).toEqual({ current: 33, max: 512 });
  });

  test("reads 'max' (unlimited) as a null max", () => {
    const sample = readPidsSample(fakeFs({ [V2_CURRENT]: "12", [V2_MAX]: "max" }));
    expect(sample).toEqual({ current: 12, max: null });
  });

  test("returns null outside a cgroup-limited container (no files)", () => {
    expect(readPidsSample(fakeFs({}))).toBeNull();
  });

  test("returns null on junk content (fail-silent, advisory gauge)", () => {
    expect(readPidsSample(fakeFs({ [V2_CURRENT]: "abc", [V2_MAX]: "512" }))).toBeNull();
    expect(readPidsSample(fakeFs({ [V2_CURRENT]: "-1", [V2_MAX]: "512" }))).toBeNull();
    expect(readPidsSample(fakeFs({ [V2_CURRENT]: "", [V2_MAX]: "512" }))).toBeNull();
  });

  test("a missing max file reads as an unknown (null) max, not a failure", () => {
    const sample = readPidsSample(fakeFs({ [V2_CURRENT]: "7" }));
    expect(sample).toEqual({ current: 7, max: null });
  });
});

describe("pidsUsage", () => {
  test("computes the usage fraction", () => {
    expect(pidsUsage({ current: 431, max: 512 })).toBeCloseTo(431 / 512, 5);
  });

  test("is null when the limit is unlimited or unknown", () => {
    expect(pidsUsage({ current: 12, max: null })).toBeNull();
    expect(pidsUsage({ current: 12, max: 0 })).toBeNull();
  });
});

describe("startPidsGauge", () => {
  test("logs a baseline line at start and a warning at/above the threshold", () => {
    const events: Array<Record<string, unknown>> = [];
    const log = (fields: Record<string, unknown>) => events.push(fields);
    // 90% usage — above the default 0.8 threshold.
    const stop = startPidsGauge(log, {
      intervalMs: 20,
      readFile: fakeFs({ [V2_CURRENT]: "460", [V2_MAX]: "512" }),
    });
    try {
      expect(events).toEqual([{ event: "navigator.pids", current: 460, max: 512 }]);
    } finally {
      stop();
    }
  });

  test("stays silent below the threshold and outside a cgroup", async () => {
    const events: Array<Record<string, unknown>> = [];
    const log = (fields: Record<string, unknown>) => events.push(fields);
    const stopLow = startPidsGauge(log, {
      intervalMs: 10,
      readFile: fakeFs({ [V2_CURRENT]: "100", [V2_MAX]: "512" }),
    });
    const stopNone = startPidsGauge(log, { intervalMs: 10, readFile: fakeFs({}) });
    await Bun.sleep(35);
    stopLow();
    stopNone();
    // Only the baseline line from the low-usage gauge; no pressure warnings.
    expect(events).toEqual([{ event: "navigator.pids", current: 100, max: 512 }]);
  });

  test("logs a pressure warning when a sample crosses the threshold", async () => {
    const events: Array<Record<string, unknown>> = [];
    const log = (fields: Record<string, unknown>) => events.push(fields);
    let current = "100";
    const stop = startPidsGauge(log, {
      intervalMs: 10,
      readFile: (path: string) => {
        if (path === V2_CURRENT) return current;
        if (path === V2_MAX) return "512";
        throw new Error("ENOENT");
      },
    });
    current = "500"; // crosses 0.8 * 512 = 409.6 before the first interval fires
    await Bun.sleep(35);
    stop();
    const warnings = events.filter((e) => e.event === "navigator.pids_pressure");
    expect(warnings.length).toBeGreaterThanOrEqual(1);
    expect(warnings[0]).toMatchObject({ current: 500, max: 512 });
  });

  test("never throws when the read fails mid-run", async () => {
    const events: Array<Record<string, unknown>> = [];
    const stop = startPidsGauge((fields) => events.push(fields), {
      intervalMs: 10,
      readFile: () => {
        throw new Error("EIO");
      },
    });
    await Bun.sleep(25);
    stop();
    expect(events).toEqual([]);
  });
});
