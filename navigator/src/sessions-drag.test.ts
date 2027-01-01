/**
 * 0.9.19 navigator drag runtime tests (browser_act action "drag").
 *
 * Covers:
 * - all four endpoint combinations (ref/coords source x ref/coords
 *   destination) through the raw page.mouse.move/down/move/up sequence;
 * - the steps hint forwarding (default 8, explicit value);
 * - the SOURCE endpoint validated BEFORE any mouse event (a bad source
 *   dispatches nothing, fails with act_target_unresolvable or
 *   drag_out_of_viewport, and never taints the session);
 * - a coordinates destination validated BEFORE input dispatch;
 * - a REF destination resolved AFTER mouse.down (drop zones may appear
 *   during the drag);
 * - destination resolution failure after mouse.down: mouse.up still runs
 *   (finally), the error is act_target_unresolvable with an
 *   uncertain-outcome message, and the healthy session is NOT tainted;
 * - a wedged input dispatch hits the act backstop: drag_timeout + taint;
 * - a driver failure maps to drag_failed WITHOUT tainting, and a
 *   Playwright-native timeout maps to drag_timeout WITHOUT tainting;
 * - batch fail-fast stops trailing actions on a drag failure;
 * - the runtime mode guard (actions[] mutually exclusive with
 *   from/to/steps) and the drag field-shape defenses.
 *
 * Uses the shared fake-browser harness (../test/fake-browser) against a real
 * egress ingress and loopback proxy — the same pattern as
 * sessions-tickets.test.ts.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { makeHarness, type TicketPageSpec } from "../test/fake-browser";
import { EgressIngress } from "./egress-ingress";
import { SessionService } from "./session-service";
import {
  NavigatorError,
  setActBackstopMsForTests,
  setActTargetResolutionTimeoutMsForTests,
} from "./sessions";

// ---------------------------------------------------------------------------
// SessionService wiring (same pattern as sessions-tickets.test.ts)
// ---------------------------------------------------------------------------

let act: SessionService["act"];
let closeSession: SessionService["closeSession"];
let configureBrowserLaunch: SessionService["configureBrowserLaunch"];
let killAll: SessionService["killAll"];
let openSession: SessionService["openSession"];
let sessionCount: SessionService["sessionCount"];

function useService(next: SessionService): void {
  ({ act, closeSession, configureBrowserLaunch, killAll, openSession, sessionCount } = next);
}

const hasOpenssl = Bun.which("openssl") !== null;

const TOKEN = "a".repeat(64);
const BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const SESSION = "bs_drag-test";

let dir: string;
let ingress: EgressIngress;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for these tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-drag-"));
  const result = Bun.spawnSync({
    cmd: [
      "openssl",
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      "ingress.key",
      "-out",
      "ingress.crt",
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=localhost",
    ],
    cwd: dir,
    stdout: "pipe",
    stderr: "pipe",
  });
  if (result.exitCode !== 0) {
    throw new Error(`openssl failed: ${result.stderr.toString()}`);
  }
  ingress = new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(dir, "ingress.key"),
    tlsCertPath: join(dir, "ingress.crt"),
  });
  await ingress.start();
  useService(
    new SessionService({ egressIngress: ingress, artifactStore: null, profileStore: null }),
  );
});

afterEach(async () => {
  await killAll().catch(() => {});
  configureBrowserLaunch({});
  setActBackstopMsForTests(null);
  setActTargetResolutionTimeoutMsForTests(null);
});

afterAll(async () => {
  await ingress.stop().catch(() => {});
  rmSync(dir, { recursive: true, force: true });
});

function openInput(overrides: Record<string, unknown> = {}) {
  return {
    sessionId: SESSION,
    exclaveId: "ex_drag-test",
    token: TOKEN,
    grantExpiresAt: Date.now() + 60_000,
    hubBootId: BOOT_ID,
    maxResultBytes: 100_000,
    ...overrides,
  };
}

/** The fake viewport is 1280x720 (see test/fake-browser.ts viewportSize). */
const dragSpec = (overrides: Partial<TicketPageSpec> = {}): TicketPageSpec => ({
  url: "https://example.com/",
  title: "Fake",
  frames: [
    {
      url: "https://example.com/",
      fields: [
        {
          id: "src",
          matches: [],
          tag: "div",
          ref: "e1",
          box: { x: 10, y: 10, width: 100, height: 20 },
        },
        {
          id: "dst",
          matches: [],
          tag: "div",
          ref: "e2",
          box: { x: 500, y: 400, width: 40, height: 40 },
        },
      ],
    },
  ],
  ...overrides,
});

const makeSession = async (pageSpec: TicketPageSpec) => {
  const harness = makeHarness(pageSpec);
  configureBrowserLaunch({ launcher: async () => harness.browser });
  await openSession(openInput());
  return harness;
};

// Source center: (10+100/2, 10+20/2) = (60, 20); destination center:
// (500+40/2, 400+40/2) = (520, 420).

describe("0.9.19 drag: endpoint combinations and the raw mouse sequence", () => {
  test("ref source to ref destination runs move/down/move(steps)/up", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const result = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { ref: "e2" },
      });
      expect(result.ok).toBe(true);
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 60, y: 20 },
        { type: "down" },
        { type: "move", x: 520, y: 420, steps: 8 },
        { type: "up" },
      ]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("ref source to coordinates destination", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const result = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { x: 700, y: 500 },
      });
      expect(result.ok).toBe(true);
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 60, y: 20 },
        { type: "down" },
        { type: "move", x: 700, y: 500, steps: 8 },
        { type: "up" },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("coordinates source to ref destination", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const result = await act(SESSION, {
        action: "drag",
        from: { x: 100, y: 100 },
        to: { ref: "e2" },
      });
      expect(result.ok).toBe(true);
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 100, y: 100 },
        { type: "down" },
        { type: "move", x: 520, y: 420, steps: 8 },
        { type: "up" },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("coordinates source to coordinates destination forwards an explicit steps hint", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const result = await act(SESSION, {
        action: "drag",
        from: { x: 100, y: 100 },
        to: { x: 700, y: 500 },
        steps: 3,
      });
      expect(result.ok).toBe(true);
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 100, y: 100 },
        { type: "down" },
        { type: "move", x: 700, y: 500, steps: 3 },
        { type: "up" },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("0.9.19 drag: source validated before any mouse event", () => {
  test("an unresolvable source ref dispatches nothing and never taints", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { ref: "e999" },
        to: { x: 700, y: 500 },
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_target_unresolvable");
      expect(harness.state.mouseEvents).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("source coordinates outside the live viewport fail closed with drag_out_of_viewport", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { x: 5000, y: 10 },
        to: { x: 700, y: 500 },
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("drag_out_of_viewport");
      expect(harness.state.mouseEvents).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a ref source whose box lies outside the viewport fails closed with drag_out_of_viewport", async () => {
    const harness = await makeSession(
      dragSpec({
        frames: [
          {
            url: "https://example.com/",
            fields: [
              {
                id: "offscreen",
                matches: [],
                tag: "div",
                ref: "e1",
                box: { x: 2000, y: 10, width: 100, height: 20 },
              },
            ],
          },
        ],
      }),
    );
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { x: 700, y: 500 },
      }).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("drag_out_of_viewport");
      expect(harness.state.mouseEvents).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("coordinates destination outside the viewport is refused BEFORE input dispatch", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { x: 700, y: 5000 },
      }).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("drag_out_of_viewport");
      // Validated before input: not even the initial move happened.
      expect(harness.state.mouseEvents).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("0.9.19 drag: ref destination resolved after mouse.down", () => {
  test("a drop zone that appears during the drag resolves and completes", async () => {
    const spec = dragSpec({
      onAction: (action, pageRt) => {
        if (action === "mouse_down") {
          // The drop zone only exists once the drag is in flight.
          const main = pageRt.spec.frames[0];
          if (main !== undefined) {
            main.fields = [
              ...(main.fields ?? []),
              {
                id: "dropzone",
                matches: [],
                tag: "div",
                ref: "e9",
                box: { x: 900, y: 600, width: 50, height: 50 },
              },
            ];
          }
        }
      },
    });
    // The destination ref e9 does NOT exist before mouse.down (the default
    // spec fields are only e1/e2; the onAction hook above adds e9 mid-drag).
    const harness = await makeSession(spec);
    try {
      const result = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { ref: "e9" },
      });
      expect(result.ok).toBe(true);
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 60, y: 20 },
        { type: "down" },
        { type: "move", x: 925, y: 625, steps: 8 },
        { type: "up" },
      ]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("an unresolvable destination after mouse.down releases the button, answers act_target_unresolvable with an uncertain message, and does not taint", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { ref: "e999" },
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("act_target_unresolvable");
      expect((err as NavigatorError).message).toContain("after the drag source was pressed");
      // move + down happened; the finally released the button; no drop move.
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 60, y: 20 },
        { type: "down" },
        { type: "up" },
      ]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a wedged destination boundingBox hits the resolution bound and releases the button", async () => {
    const harness = await makeSession(
      dragSpec({
        frames: [
          {
            url: "https://example.com/",
            fields: [
              {
                id: "src",
                matches: [],
                tag: "div",
                ref: "e1",
                box: { x: 10, y: 10, width: 100, height: 20 },
              },
              { id: "dst", matches: [], tag: "div", ref: "e2", hangBox: true },
            ],
          },
        ],
      }),
    );
    setActTargetResolutionTimeoutMsForTests(50);
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { ref: "e2" },
      }).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("act_target_unresolvable");
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 60, y: 20 },
        { type: "down" },
        { type: "up" },
      ]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("0.9.19 drag: failure code mapping", () => {
  test("a wedged input dispatch hits the act backstop: drag_timeout AND taint", async () => {
    await makeSession(dragSpec({ hangMouse: true }));
    setActBackstopMsForTests(100);
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { x: 700, y: 500 },
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("drag_timeout");
      // The wedged backstop taints the session (fail-closed).
      expect(sessionCount()).toBe(0);
    } finally {
      await closeSession(SESSION).catch(() => {});
    }
  });

  test("a driver failure maps to drag_failed WITHOUT tainting", async () => {
    await makeSession(dragSpec({ mouseError: new Error("driver exploded") }));
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { x: 700, y: 500 },
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).code).toBe("drag_failed");
      expect((err as NavigatorError).message).not.toContain("driver exploded");
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("a Playwright-native timeout maps to drag_timeout WITHOUT tainting", async () => {
    const timeoutError = Object.assign(new Error("Timeout 30000ms exceeded"), {
      name: "TimeoutError",
    });
    await makeSession(dragSpec({ mouseError: timeoutError }));
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { x: 700, y: 500 },
      }).catch((e: unknown) => e);
      expect((err as NavigatorError).code).toBe("drag_timeout");
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });
});

describe("0.9.19 drag: batch fail-fast and runtime guards", () => {
  test("a failing drag item stops the batch; trailing actions do not execute", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const result = await act(SESSION, {
        actions: [
          { action: "drag", from: { ref: "e1" }, to: { x: 700, y: 500 } },
          { action: "drag", from: { ref: "e999" }, to: { x: 700, y: 500 } },
          { action: "click_at", x: 10, y: 10 },
        ],
      });
      expect(result.ok).toBe(false);
      expect(result.stoppedReason).toBe("error");
      expect(result.actions?.length).toBe(2);
      expect(result.actions?.[0]).toEqual({ action: "drag", ok: true });
      expect(result.actions?.[1]?.ok).toBe(false);
      expect(result.actions?.[1]?.code).toBe("act_target_unresolvable");
      // Only the first drag ran; the trailing click_at never executed.
      expect(harness.state.mouseEvents).toEqual([
        { type: "move", x: 60, y: 20 },
        { type: "down" },
        { type: "move", x: 700, y: 500, steps: 8 },
        { type: "up" },
      ]);
      expect(harness.state.actions).toEqual([]);
      expect(sessionCount()).toBe(1);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("actions[] is mutually exclusive with from/to/steps at runtime", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const err = await act(SESSION, {
        actions: [{ action: "click_at", x: 10, y: 10 }],
        from: { x: 1, y: 1 },
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).message).toContain("mutually exclusive");
      expect(harness.state.mouseEvents).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("drag refuses top-level ref/text/key/x/y (runtime defense in depth)", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const err = await act(SESSION, {
        action: "drag",
        from: { ref: "e1" },
        to: { ref: "e2" },
        ref: "e1",
      }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).message).toContain("from/to endpoints only");
      expect(harness.state.mouseEvents).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });

  test("drag requires both endpoints at runtime", async () => {
    const harness = await makeSession(dragSpec());
    try {
      const err = await act(SESSION, { action: "drag", from: { ref: "e1" } }).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(NavigatorError);
      expect((err as NavigatorError).message).toContain("requires from and to");
      expect(harness.state.mouseEvents).toEqual([]);
    } finally {
      await closeSession(SESSION);
    }
  });
});
