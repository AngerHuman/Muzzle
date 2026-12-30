import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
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
  prepareActivation,
  readMarker,
  restorePrevious,
  runActivation,
  writeMarker,
} from "./activation";
import type { UpdateFs } from "./install";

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
    expect(planRecovery(null, true, "0.3.0")).toBe("none");
  });

  test("an unproven start is watched, and a missing .prev cannot roll back", () => {
    expect(planRecovery(marker({ attempts: 1 }), true, "0.3.0")).toBe("watch");
    expect(planRecovery(marker({ attempts: 99 }), false, "0.3.0")).toBe("watch");
  });

  test("three fast deaths in a row roll back to the previous release", () => {
    expect(planRecovery(marker({ attempts: MAX_ACTIVATION_ATTEMPTS - 1 }), true, "0.3.0")).toBe(
      "watch",
    );
    expect(planRecovery(marker({ attempts: MAX_ACTIVATION_ATTEMPTS }), true, "0.3.0")).toBe(
      "rollback",
    );
  });

  test("a marker that names another version is foreign and fails closed", () => {
    // A swap that never completed (or a leftover from an older release) must
    // never drive the counter or a rollback (0.10.5 T2).
    expect(planRecovery(marker({ version: "0.9.9", attempts: 99 }), true, "0.3.0")).toBe("foreign");
    expect(planRecovery(marker({ version: "0.9.9", attempts: 0 }), false, "0.3.0")).toBe("foreign");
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

  test("works even when the binary is absent (crash between the swap renames)", () => {
    // 0.10.5 T2: a crash between `binary -> .prev` and `staged -> binary`
    // leaves no live binary; the restore must not refuse that state.
    const fs = memoryFs({ [PATHS.previous]: "working-v2" });

    expect(restorePrevious(PATHS, fs)).toBe(true);
    expect(fs.files.get(PATHS.binary)).toBe("working-v2");
    expect(fs.exists(PATHS.previous)).toBe(false);
  });

  test("does nothing when there is nothing to restore", () => {
    const fs = memoryFs({ [PATHS.binary]: "only" });
    expect(restorePrevious(PATHS, fs)).toBe(false);
    expect(fs.files.get(PATHS.binary)).toBe("only");
  });
});

describe("activate", () => {
  test("execs the now-live binary with the given argv and env", () => {
    // The crash-loop marker is written by prepareActivation BEFORE the swap,
    // so activate() itself only replaces the image.
    const calls: Array<{ path: string; argv: string[]; env: Record<string, string> }> = [];

    activate({
      binary: PATHS.binary,
      argv: [PATHS.binary],
      env: { PATH: "/usr/bin", MUZZLE_MCP_STATE: '{"era":"legacy","initialized":true}' },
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
  });
});

/**
 * The prepare step (0.10.5 T2): the crash-loop marker first, then the verified
 * swap of the staged file into the live path. Driven through two in-memory
 * file systems so the exact order and every failure window can be asserted.
 */
interface MemoryUpdateFs extends UpdateFs {
  files: Map<string, Uint8Array>;
  calls: string[];
}

function memoryUpdateFs(initial: Record<string, string> = {}): MemoryUpdateFs {
  const files = new Map<string, Uint8Array>();
  for (const [path, contents] of Object.entries(initial)) {
    files.set(path, new TextEncoder().encode(contents));
  }
  const calls: string[] = [];
  return {
    files,
    calls,
    exists: (path) => files.has(path),
    size: (path) => files.get(path)?.byteLength ?? null,
    mkdir: (path) => calls.push(`mkdir ${path}`),
    readFile: (path) => {
      const contents = files.get(path);
      if (!contents) throw new Error(`ENOENT: ${path}`);
      return contents;
    },
    writeChunk: (path, offset, data) => {
      calls.push(`write ${path} @${offset}`);
      const current = files.get(path) ?? new Uint8Array(offset + data.byteLength);
      const next = new Uint8Array(Math.max(current.byteLength, offset + data.byteLength));
      next.set(current);
      next.set(data, offset);
      files.set(path, next);
    },
    fsync: (path) => calls.push(`fsync ${path}`),
    chmod: (path, mode) => calls.push(`chmod ${path} ${mode.toString(8)}`),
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

const STAGED_PATHS = {
  binary: "/rt/muzzle-mcp",
  previous: "/rt/muzzle-mcp.prev",
  staged: "/rt/muzzle-mcp.staged",
  stagedMarker: "/rt/staged.json",
  marker: "/rt/activate.json",
};

describe("prepareActivation", () => {
  const STAGED_BYTES = new TextEncoder().encode("the new release");
  const STAGED_SHA = createHash("sha256").update(STAGED_BYTES).digest("hex");

  function stagedMarkerContents(version = "0.3.0", sha256 = STAGED_SHA): string {
    return `${JSON.stringify({ version, sha256 })}\n`;
  }

  test("writes the crash-loop marker, then swaps the staged file into the live path", async () => {
    const activationFs = memoryFs();
    const updateFs = memoryUpdateFs({
      [STAGED_PATHS.binary]: "old release",
      [STAGED_PATHS.staged]: "the new release",
      [STAGED_PATHS.stagedMarker]: stagedMarkerContents(),
    });

    await prepareActivation({
      paths: STAGED_PATHS,
      version: "0.3.0",
      sha256: STAGED_SHA,
      fs: activationFs,
      updateFs,
      now: () => 1_000_000,
    });

    // The marker names the version about to run, before any rename happened.
    expect(readMarker(activationFs, STAGED_PATHS.marker)).toEqual({
      version: "0.3.0",
      attempts: 0,
      startedAt: new Date(1_000_000).toISOString(),
    });
    expect(updateFs.calls).toEqual([
      `rename ${STAGED_PATHS.binary} -> ${STAGED_PATHS.previous}`,
      `rename ${STAGED_PATHS.staged} -> ${STAGED_PATHS.binary}`,
      `remove ${STAGED_PATHS.stagedMarker}`,
    ]);
    expect(new TextDecoder().decode(updateFs.files.get(STAGED_PATHS.binary))).toBe(
      "the new release",
    );
    expect(new TextDecoder().decode(updateFs.files.get(STAGED_PATHS.previous))).toBe("old release");
    expect(updateFs.exists(STAGED_PATHS.staged)).toBe(false);
  });

  test("a broken staged marker fails closed: nothing on disk moves", async () => {
    const activationFs = memoryFs();
    const updateFs = memoryUpdateFs({
      [STAGED_PATHS.binary]: "old release",
      [STAGED_PATHS.staged]: "the new release",
      [STAGED_PATHS.stagedMarker]: "not json",
    });

    const failure = prepareActivation({
      paths: STAGED_PATHS,
      version: "0.3.0",
      sha256: STAGED_SHA,
      fs: activationFs,
      updateFs,
    });

    await expect(failure).rejects.toMatchObject({ code: "staged_marker_invalid" });
    expect(new TextDecoder().decode(updateFs.files.get(STAGED_PATHS.binary))).toBe("old release");
    expect(updateFs.exists(STAGED_PATHS.previous)).toBe(false);
    expect(updateFs.exists(STAGED_PATHS.staged)).toBe(true);
    // No rename was attempted.
    expect(updateFs.calls.some((call) => call.startsWith("rename"))).toBe(false);
  });

  test("a staged file that fails its sha256 pin fails closed: nothing moves", async () => {
    const activationFs = memoryFs();
    const updateFs = memoryUpdateFs({
      [STAGED_PATHS.binary]: "old release",
      // The file was swapped after staging: the marker still pins the old hash.
      [STAGED_PATHS.staged]: "tampered release",
      [STAGED_PATHS.stagedMarker]: stagedMarkerContents(),
    });

    const failure = prepareActivation({
      paths: STAGED_PATHS,
      version: "0.3.0",
      sha256: STAGED_SHA,
      fs: activationFs,
      updateFs,
    });

    await expect(failure).rejects.toMatchObject({ code: "staged_sha_mismatch" });
    expect(new TextDecoder().decode(updateFs.files.get(STAGED_PATHS.binary))).toBe("old release");
    expect(updateFs.exists(STAGED_PATHS.previous)).toBe(false);
    expect(updateFs.calls.some((call) => call.startsWith("rename"))).toBe(false);
  });

  test("a marker that names another update fails closed: nothing moves", async () => {
    const activationFs = memoryFs();
    const updateFs = memoryUpdateFs({
      [STAGED_PATHS.binary]: "old release",
      [STAGED_PATHS.staged]: "the new release",
      [STAGED_PATHS.stagedMarker]: stagedMarkerContents("0.4.0"),
    });

    const failure = prepareActivation({
      paths: STAGED_PATHS,
      version: "0.3.0",
      sha256: STAGED_SHA,
      fs: activationFs,
      updateFs,
    });

    await expect(failure).rejects.toMatchObject({ code: "staged_marker_mismatch" });
    expect(new TextDecoder().decode(updateFs.files.get(STAGED_PATHS.binary))).toBe("old release");
    expect(updateFs.calls.some((call) => call.startsWith("rename"))).toBe(false);
  });

  test("a failed second rename rolls the move-aside back", async () => {
    const activationFs = memoryFs();
    const updateFs = memoryUpdateFs({
      [STAGED_PATHS.binary]: "old release",
      [STAGED_PATHS.staged]: "the new release",
      [STAGED_PATHS.stagedMarker]: stagedMarkerContents(),
    });
    const originalRename = updateFs.rename;
    updateFs.rename = (from, to) => {
      if (from === STAGED_PATHS.staged) throw new Error("EPERM: staged");
      originalRename(from, to);
    };

    const failure = prepareActivation({
      paths: STAGED_PATHS,
      version: "0.3.0",
      sha256: STAGED_SHA,
      fs: activationFs,
      updateFs,
    });

    await expect(failure).rejects.toMatchObject({ code: "install_failed" });
    // The running binary is back in place; the staged file and its marker
    // survive for a retry.
    expect(new TextDecoder().decode(updateFs.files.get(STAGED_PATHS.binary))).toBe("old release");
    expect(updateFs.exists(STAGED_PATHS.previous)).toBe(false);
    expect(updateFs.exists(STAGED_PATHS.staged)).toBe(true);
    expect(updateFs.exists(STAGED_PATHS.stagedMarker)).toBe(true);
  });
});

describe("activation environment", () => {
  test("adds the marker and the MCP state, and drops undefined values", () => {
    const env = activationEnv(
      { PATH: "/usr/bin", HOME: "/home/agent", UNSET: undefined },
      { markerPath: MARKER, mcpState: '{"era":"legacy","initialized":true}' },
    );
    expect(env).toEqual({
      PATH: "/usr/bin",
      HOME: "/home/agent",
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
    staged: () => ({ path: "/rt/muzzle-mcp.staged", version: "0.3.0", sha256: "a".repeat(64) }),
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

  test("prepare runs after the last idle check and before the point of no return", async () => {
    const harness = activationHarness({
      prepare: () => {
        harness.calls.push("prepare");
      },
    });

    expect(await runActivation(harness.deps)).toEqual({ kind: "activated" });
    expect(harness.calls).toEqual(["drain", "prepare", "stop", "exec 0.3.0"]);
  });

  test("a throwing prepare fails BEFORE the stop: nothing is torn down (0.10.5 T2)", async () => {
    // The prepare step is where the pin verification and the swap live. Its
    // failure must keep the tunnel up — no session stop, no abort, no exec —
    // so no live egress manager or pending call is wiped for an activation
    // that did not happen.
    const harness = activationHarness({
      prepare: () => {
        harness.calls.push("prepare");
        throw new Error("staged_sha_mismatch: the staged file failed its pin");
      },
    });

    const result = await runActivation(harness.deps);

    expect(result).toMatchObject({ kind: "failed", stopped: false });
    expect(harness.calls).toEqual(["drain", "prepare"]);
    expect(harness.calls).not.toContain("stop");
    expect(harness.calls.some((call) => call.startsWith("exec"))).toBe(false);
  });

  test("prepare is not called when the attempt is postponed", async () => {
    const harness = activationHarness({
      prepare: () => {
        harness.calls.push("prepare");
      },
    });
    harness.setPending(1);

    expect(await runActivation(harness.deps)).toEqual({ kind: "idle" });
    expect(harness.calls).toEqual([]);
  });
});
