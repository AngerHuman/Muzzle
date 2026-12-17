import { describe, expect, test } from "bun:test";
import {
  ACTIVATION_DRAIN_MS,
  ACTIVATION_SETTLE_MS,
  type ActivationDeps,
  type ActivationFs,
  type ActivationMarker,
  activate,
  activationEnv,
  bumpMarker,
  clearMarker,
  HEALTHY_START_MS,
  MAX_ACTIVATION_ATTEMPTS,
  planRecovery,
  readMarker,
  restorePrevious,
  runActivation,
  writeMarker,
} from "./activation";

/**
 * Activation (`docs/design/self-update.md`): `process.execve` replaces the image
 * in place, so the pid and the pipes survive. What is testable without a real
 * exec is the contract *around* it — the marker that proves a start, the
 * crash-loop counter and the restore of `.prev` — and that is what this file
 * pins down. The exec itself is verified end to end in `e2e/binary.e2e.ts`
 * ("process.execve keeps the pid, the pipes and the environment"), where a
 * replaced image is a real thing.
 */

interface MemoryFs extends ActivationFs {
  files: Map<string, string>;
  calls: string[];
}

function memoryFs(initial: Record<string, string> = {}): MemoryFs {
  const files = new Map(Object.entries(initial));
  const calls: string[] = [];
  return {
    files,
    calls,
    exists: (path) => files.has(path),
    read: (path) => {
      const contents = files.get(path);
      if (contents === undefined) throw new Error(`ENOENT: ${path}`);
      return contents;
    },
    write: (path, contents) => {
      calls.push(`write ${path}`);
      files.set(path, contents);
    },
    rename: (from, to) => {
      calls.push(`rename ${from} -> ${to}`);
      const contents = files.get(from);
      if (contents === undefined) throw new Error(`ENOENT: ${from}`);
      files.delete(from);
      files.set(to, contents);
    },
    remove: (path) => {
      calls.push(`remove ${path}`);
      files.delete(path);
    },
  };
}

const PATHS = { binary: "/rt/muzzle-mcp", previous: "/rt/muzzle-mcp.prev" };
const MARKER = "/rt/activate.json";

function marker(overrides: Partial<ActivationMarker> = {}): ActivationMarker {
  return {
    version: "0.3.0",
    attempts: 0,
    startedAt: new Date(1_000_000).toISOString(),
    ...overrides,
  };
}

describe("activation marker", () => {
  test("round-trips through the file", () => {
    const fs = memoryFs();
    writeMarker(fs, MARKER, marker({ attempts: 2 }));
    expect(readMarker(fs, MARKER)).toEqual(marker({ attempts: 2 }));
  });

  test("a missing or unreadable marker is not a reason to refuse to start", () => {
    const fs = memoryFs();
    expect(readMarker(fs, MARKER)).toBeNull();
    for (const contents of [
      "not json",
      "[]",
      "{}",
      '{"version":"0.3.0","attempts":-1,"startedAt":"2026-01-01T00:00:00.000Z"}',
      '{"version":"0.3.0","attempts":1}',
      '{"version":"0.3.0","attempts":1,"startedAt":"nope"}',
    ]) {
      fs.files.set(MARKER, contents);
      expect(readMarker(fs, MARKER)).toBeNull();
    }
  });

  test("clearing removes the file once", () => {
    const fs = memoryFs({ [MARKER]: JSON.stringify(marker()) });
    clearMarker(fs, MARKER);
    expect(fs.exists(MARKER)).toBe(false);
    clearMarker(fs, MARKER);
    expect(fs.calls.filter((call) => call === `remove ${MARKER}`).length).toBe(1);
  });
});

describe("recovery plan", () => {
  test("no marker is an ordinary start", () => {
    expect(planRecovery(null, true)).toBe("none");
  });

  test("an unproven start is watched, and a missing .prev cannot roll back", () => {
    expect(planRecovery(marker({ attempts: 1 }), true)).toBe("watch");
    expect(planRecovery(marker({ attempts: 99 }), false)).toBe("watch");
  });

  test("three fast deaths in a row roll back to the previous release", () => {
    expect(planRecovery(marker({ attempts: MAX_ACTIVATION_ATTEMPTS - 1 }), true)).toBe("watch");
    expect(planRecovery(marker({ attempts: MAX_ACTIVATION_ATTEMPTS }), true)).toBe("rollback");
  });

  test("a start that outlived the healthy window resets the counter", () => {
    const fs = memoryFs();
    const now = 10_000_000;
    writeMarker(
      fs,
      MARKER,
      marker({ attempts: 2, startedAt: new Date(now - HEALTHY_START_MS - 1).toISOString() }),
    );

    const next = bumpMarker(fs, MARKER, readMarker(fs, MARKER) as ActivationMarker, now);

    expect(next.attempts).toBe(1);
    expect(next.startedAt).toBe(new Date(now).toISOString());
  });

  test("a fast death increments the counter", () => {
    const fs = memoryFs();
    const now = 10_000_000;
    writeMarker(fs, MARKER, marker({ attempts: 2, startedAt: new Date(now - 100).toISOString() }));

    const next = bumpMarker(fs, MARKER, readMarker(fs, MARKER) as ActivationMarker, now);

    expect(next.attempts).toBe(3);
  });
});

describe("restorePrevious", () => {
  test("puts .prev back and keeps the broken release for inspection", () => {
    const fs = memoryFs({
      [PATHS.binary]: "broken-v3",
      [PATHS.previous]: "working-v2",
    });

    expect(restorePrevious(PATHS, fs)).toBe(true);
    expect(fs.files.get(PATHS.binary)).toBe("working-v2");
    expect(fs.files.get(`${PATHS.binary}.failed`)).toBe("broken-v3");
    expect(fs.exists(PATHS.previous)).toBe(false);
  });

  test("does nothing when there is nothing to restore", () => {
    const fs = memoryFs({ [PATHS.binary]: "only" });
    expect(restorePrevious(PATHS, fs)).toBe(false);
    expect(fs.files.get(PATHS.binary)).toBe("only");
  });
});

describe("activate", () => {
  test("writes the marker, then execs the staged path with the given argv and env", () => {
    const fs = memoryFs();
    const calls: Array<{ path: string; argv: string[]; env: Record<string, string> }> = [];

    activate({
      binary: PATHS.binary,
      argv: [PATHS.binary],
      env: { PATH: "/usr/bin", MUZZLE_MCP_STATE: '{"era":"legacy","initialized":true}' },
      markerPath: MARKER,
      version: "0.3.0",
      fs,
      execve: (path, argv, env) => {
        // The real `process.execve` never returns; the fake records and returns
        // so the assertions below can run.
        calls.push({ path, argv, env });
      },
    });

    expect(calls).toEqual([
      {
        path: PATHS.binary,
        argv: [PATHS.binary],
        env: { PATH: "/usr/bin", MUZZLE_MCP_STATE: '{"era":"legacy","initialized":true}' },
      },
    ]);
    expect(readMarker(fs, MARKER)).toEqual({
      version: "0.3.0",
      attempts: 0,
      startedAt: expect.any(String),
    });
  });
});

describe("activation environment", () => {
  test("adds the marker and the MCP state, and drops undefined values", () => {
    const env = activationEnv(
      { PATH: "/usr/bin", HOME: "/home/hermes", UNSET: undefined },
      { markerPath: MARKER, mcpState: '{"era":"legacy","initialized":true}' },
    );
    expect(env).toEqual({
      PATH: "/usr/bin",
      HOME: "/home/hermes",
      MUZZLE_ACTIVATION_MARKER: MARKER,
      MUZZLE_MCP_STATE: '{"era":"legacy","initialized":true}',
    });
  });

  test("a fresh start carries no MCP state", () => {
    const env = activationEnv({ PATH: "/usr/bin" }, { markerPath: MARKER });
    expect(Object.hasOwn(env, "MUZZLE_MCP_STATE")).toBe(false);
  });
});

/**
 * The activation *sequence* (`runActivation`), which is where the safety lives:
 * the idle check has to be repeated after every await, and the exec must never
 * replace a handler that is still running. Each case below is one of those
 * orderings, driven through the seams so the timing can be made deliberate.
 */
function activationHarness(overrides: Partial<ActivationDeps> = {}) {
  const calls: string[] = [];
  const state = { pending: 0 };
  const deps: ActivationDeps = {
    staged: () => ({ path: "/rt/muzzle-mcp", version: "0.3.0" }),
    pendingCalls: () => state.pending,
    drainReports: () => {
      calls.push("drain");
      return [];
    },
    stopSession: async () => {
      calls.push("stop");
    },
    abortPending: (reason) => {
      calls.push(`abort ${reason}`);
    },
    settlePending: async (timeoutMs) => {
      calls.push(`settle ${timeoutMs}`);
    },
    exec: (staged) => {
      calls.push(`exec ${staged.version}`);
    },
    sleep: async (ms) => {
      calls.push(`sleep ${ms}`);
    },
    ...overrides,
  };
  return { deps, calls, setPending: (count: number) => (state.pending = count) };
}

describe("runActivation", () => {
  test("nothing staged is a no-op: no session is touched", async () => {
    const harness = activationHarness({ staged: () => null });

    expect(await runActivation(harness.deps)).toEqual({ kind: "idle" });
    expect(harness.calls).toEqual([]);
  });

  test("a call already in flight is not interrupted", async () => {
    const harness = activationHarness();
    harness.setPending(1);

    expect(await runActivation(harness.deps)).toEqual({ kind: "idle" });
    expect(harness.calls).toEqual([]);
  });

  test("a call that arrives during the report drain postpones the attempt before stop()", async () => {
    // The drain awaits and stdin keeps reading, so this is the window where a
    // tools/call used to be replaced by the exec.
    const harness = activationHarness();
    harness.deps.drainReports = () => {
      harness.calls.push("drain");
      harness.setPending(1);
      return [Promise.resolve()];
    };

    expect(await runActivation(harness.deps)).toEqual({ kind: "idle" });
    // Never reached the point of no return: the tunnel is still serving. The
    // race arms the deadline eagerly, so the sleep is recorded too.
    expect(harness.calls).toEqual(["drain", `sleep ${ACTIVATION_DRAIN_MS}`]);
    expect(harness.calls).not.toContain("stop");
  });

  test("an idle exclave stops the tunnel, then execs", async () => {
    // No `sudo.report` rows to drain: nothing awaits before the point of no
    // return, so nothing can slip in.
    const harness = activationHarness();

    expect(await runActivation(harness.deps)).toEqual({ kind: "activated" });
    expect(harness.calls).toEqual(["drain", "stop", "exec 0.3.0"]);
  });

  test("a call that arrives while the tunnel closes is aborted and waited for before the exec", async () => {
    const harness = activationHarness();
    harness.deps.stopSession = async () => {
      harness.calls.push("stop");
      harness.setPending(1);
    };
    harness.deps.abortPending = (reason) => {
      harness.calls.push(`abort ${reason}`);
      harness.setPending(0);
    };
    harness.deps.settlePending = async (timeoutMs) => {
      harness.calls.push(`settle ${timeoutMs}`);
    };

    expect(await runActivation(harness.deps)).toEqual({ kind: "activated" });
    expect(harness.calls).toEqual([
      "drain",
      "stop",
      "abort activation",
      `settle ${ACTIVATION_SETTLE_MS}`,
      "exec 0.3.0",
    ]);
  });

  test("a call that never settles is fatal and never exec'd over", async () => {
    const harness = activationHarness();
    harness.deps.stopSession = async () => {
      harness.calls.push("stop");
      harness.setPending(1);
    };

    const result = await runActivation(harness.deps);

    expect(result).toMatchObject({ kind: "failed", stopped: true });
    expect(harness.calls).toContain("abort activation");
    expect(harness.calls).not.toContain("exec 0.3.0");
  });

  test("a throwing exec reports the tunnel as closed so the caller can exit", async () => {
    const harness = activationHarness({
      exec: () => {
        throw new Error("ENOEXEC: bad image");
      },
    });

    const result = await runActivation(harness.deps);

    // The session was stopped before the exec, so this image can never serve
    // another call: the caller must not keep running it.
    expect(result).toMatchObject({ kind: "failed", stopped: true });
    expect(result.kind === "failed" && result.error.message).toBe("ENOEXEC: bad image");
  });

  test("a throwing stop() is still a closed tunnel: the façade is terminal either way", async () => {
    const harness = activationHarness({
      stopSession: async () => {
        throw new Error("socket already gone");
      },
    });

    expect(await runActivation(harness.deps)).toMatchObject({ kind: "failed", stopped: true });
  });

  test("a failure before stop() keeps the tunnel and is retryable", async () => {
    const harness = activationHarness({
      staged: () => {
        throw new Error("updater state is broken");
      },
    });

    const result = await runActivation(harness.deps);

    expect(result).toMatchObject({ kind: "failed", stopped: false });
    expect(harness.calls).toEqual([]);
  });

  test("a rejected report drain does not block the update", async () => {
    const harness = activationHarness({
      drainReports: () => {
        harness.calls.push("drain");
        return [Promise.reject(new Error("the Hub went away"))];
      },
    });

    expect(await runActivation(harness.deps)).toEqual({ kind: "activated" });
    expect(harness.calls).toEqual(["drain", `sleep ${ACTIVATION_DRAIN_MS}`, "stop", "exec 0.3.0"]);
  });

  test("the drain gets a deadline, not an unbounded wait", async () => {
    const harness = activationHarness({
      drainReports: () => {
        harness.calls.push("drain");
        return [new Promise(() => {})];
      },
    });

    expect(await runActivation(harness.deps)).toEqual({ kind: "activated" });
    expect(harness.calls).toEqual(["drain", `sleep ${ACTIVATION_DRAIN_MS}`, "stop", "exec 0.3.0"]);
  });
});
