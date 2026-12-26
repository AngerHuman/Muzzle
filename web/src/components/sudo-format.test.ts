import { describe, expect, test } from "bun:test";
import { posture, sudoState } from "../../test/fixtures";
import type { ExclaveExecutorPosture } from "../shared/types";
import { execdStatus, missingElevationReasons, postureBadge, setupCommand } from "./sudo-format";

/** An executor that reports nothing usable: the "no executor detected" shape. */
const NO_EXECUTOR: ExclaveExecutorPosture = {
  available: false,
  version: null,
  hostId: null,
  pinnedGrantKids: [],
  callerUid: null,
};

describe("execdStatus", () => {
  test("missing when the executor is unavailable", () => {
    expect(execdStatus(posture({ executor: NO_EXECUTOR }), null)).toBe("missing");
  });

  test("not-ready when the executor is available but cannot elevate", () => {
    const notElevatable = posture({
      executor: { ...posture().executor, hostId: null },
    });
    expect(execdStatus(notElevatable, null)).toBe("not-ready");
  });

  test("outdated when the version is outside the allowed range", () => {
    const constrained = posture({ execdVersionAllowed: "^2.1.0" });
    expect(execdStatus(constrained, null)).toBe("outdated");
    // The latest release does not matter once the allowed range refuses.
    expect(execdStatus(constrained, "2.1.0")).toBe("outdated");
  });

  test("update-available when a newer latest satisfies the allowed range", () => {
    expect(execdStatus(posture(), "2.1.0")).toBe("update-available");
  });

  test("ok when the version satisfies the range and no newer latest is known", () => {
    expect(execdStatus(posture(), null)).toBe("ok");
    expect(execdStatus(posture(), "2.0.0")).toBe("ok");
    expect(execdStatus(posture(), "1.9.0")).toBe("ok");
    // An unparseable latest is ignored, not a badge.
    expect(execdStatus(posture(), "not-a-version")).toBe("ok");
  });
});

describe("postureBadge", () => {
  test("revoked wins over everything", () => {
    expect(postureBadge(sudoState(), true, "ok", null)).toEqual({
      tone: "revoked",
      label: "Revoked",
    });
  });

  test("no posture reads as the legacy offline badge", () => {
    expect(postureBadge(sudoState({ posture: null }), false, "missing", null)).toEqual({
      tone: "offline",
      label: "No posture reported (legacy binary)",
    });
  });

  test("non-Linux postures are offline, whatever the execd verdict", () => {
    expect(
      postureBadge(sudoState({ posture: posture({ os: "darwin" }) }), false, "ok", null),
    ).toEqual({ tone: "offline", label: "macOS · unsupported in v2" });
    expect(
      postureBadge(sudoState({ posture: posture({ os: "win32" }) }), false, "ok", null),
    ).toEqual({ tone: "offline", label: "Windows · unsupported in v2" });
  });

  test("the execd verdict drives the Linux badge", () => {
    const sudo = sudoState();
    expect(postureBadge(sudo, false, "missing", null)).toEqual({
      tone: "warn",
      label: "Linux · no executor detected",
    });
    expect(postureBadge(sudo, false, "not-ready", null)).toEqual({
      tone: "warn",
      label: "Linux · executor not ready",
    });
    expect(postureBadge(sudo, false, "update-available", "2.1.0")).toEqual({
      tone: "warn",
      label: "Linux · update available (execd 2.1.0)",
    });
    expect(postureBadge(sudo, false, "ok", null)).toEqual({
      tone: "active",
      label: "Linux · muzzle-execd 2.0.0",
    });
  });

  test("outdated names the version and the allowed range", () => {
    const constrained = sudoState({ posture: posture({ execdVersionAllowed: "^2.1.0" }) });
    expect(postureBadge(constrained, false, "outdated", null)).toEqual({
      tone: "warn",
      label: "Linux · execd outdated (2.0.0 not in ^2.1.0)",
    });
  });

  test("an ok badge without a version omits it", () => {
    const versionless = sudoState({
      posture: posture({ executor: { ...posture().executor, version: null } }),
    });
    expect(postureBadge(versionless, false, "ok", null)).toEqual({
      tone: "active",
      label: "Linux · muzzle-execd",
    });
  });
});

describe("missingElevationReasons", () => {
  test("an elevatable posture misses nothing", () => {
    expect(missingElevationReasons(posture())).toEqual([]);
  });

  test("lists each missing piece", () => {
    const broken = posture({
      executor: {
        available: true,
        version: "2.0.0",
        hostId: null,
        pinnedGrantKids: [],
        callerUid: 0,
      },
    });
    expect(missingElevationReasons(broken)).toEqual([
      "host identity",
      "no pinned signing keys",
      "non-root caller uid",
    ]);
  });

  test("a null caller uid reads as non-root", () => {
    const noUid = posture({
      executor: { ...posture().executor, callerUid: null },
    });
    expect(missingElevationReasons(noUid)).toEqual(["non-root caller uid"]);
  });
});

describe("setupCommand", () => {
  test("pins the agent uid from the posture", () => {
    expect(setupCommand(1000)).toBe("sudo ./muzzle-mcp --sudo-gate --allow-uid 1000");
  });

  test("falls back to the <uid> placeholder without one", () => {
    expect(setupCommand(null)).toBe("sudo ./muzzle-mcp --sudo-gate --allow-uid <uid>");
  });
});
