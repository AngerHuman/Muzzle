import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { validateHostState } from "@muzzle/protocol/host-state";
import { ensureHostState, HostStateError } from "./host-state";

/**
 * The `host.json` writer against a temp root: the create/union/immutability
 * contract, the atomic write, and the lock — including the stale-lock steal,
 * because a `--sudo-gate` killed mid-run must not wedge the next one.
 */

const dirs: string[] = [];

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempState(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-host-state-"));
  dirs.push(dir);
  return join(dir, "state", "host.json");
}

function readState(path: string): unknown {
  return JSON.parse(readFileSync(path, "utf8"));
}

let counter = 0;
function sequenceHostIds(): () => string {
  return () => {
    counter += 1;
    return `host_0194f0c0-1111-7222-8333-${String(counter).padStart(12, "0")}`;
  };
}

describe("ensureHostState", () => {
  test("creates the file, the directory and the first hostId", () => {
    const path = tempState();
    const outcome = ensureHostState({
      path,
      uid: 1001,
      exclaveId: "ex_b9b8d009",
      newHostId: sequenceHostIds(),
    });

    expect(outcome.created).toBe(true);
    expect(outcome.changed).toBe(true);
    expect(outcome.state.hostId).toMatch(/^host_/);
    expect(outcome.state.allowedUids).toEqual([1001]);
    expect(outcome.state.allowedExclaves).toEqual(["ex_b9b8d009"]);

    // On disk: valid `host.json`, 0644, parent directory created.
    const onDisk = readState(path);
    expect(validateHostState(onDisk).ok).toBe(true);
    expect(statSync(path).mode & 0o777).toBe(0o644);
    expect(statSync(dirname(path)).isDirectory()).toBe(true);
  });

  test("a re-run is a no-op that keeps the hostId", () => {
    const path = tempState();
    const newHostId = sequenceHostIds();
    const first = ensureHostState({ path, uid: 1001, exclaveId: "ex_a", newHostId });
    const second = ensureHostState({ path, uid: 1001, exclaveId: "ex_a", newHostId });

    expect(second.created).toBe(false);
    expect(second.changed).toBe(false);
    expect(second.state.hostId).toBe(first.state.hostId);
    expect(second.state.allowedUids).toEqual([1001]);
    expect(second.state.allowedExclaves).toEqual(["ex_a"]);
  });

  test("a second exclave/uid only appends, never rewrites the identity", () => {
    const path = tempState();
    const newHostId = sequenceHostIds();
    const first = ensureHostState({ path, uid: 1001, exclaveId: "ex_a", newHostId });
    const second = ensureHostState({ path, uid: 1002, exclaveId: "ex_b", newHostId });

    expect(second.changed).toBe(true);
    expect(second.state.hostId).toBe(first.state.hostId);
    expect(second.state.allowedUids).toEqual([1001, 1002]);
    expect(second.state.allowedExclaves).toEqual(["ex_a", "ex_b"]);

    // Order is preserved on disk, so a diff between installs stays readable.
    const onDisk = readState(path) as { allowedUids: number[] };
    expect(onDisk.allowedUids).toEqual([1001, 1002]);
  });

  test("an existing hostId survives a different generator (immutability)", () => {
    const path = tempState();
    ensureHostState({ path, uid: 1001, exclaveId: "ex_a", newHostId: () => "host_first00000001" });
    const second = ensureHostState({
      path,
      uid: 1003,
      exclaveId: "ex_c",
      newHostId: () => "host_second0000002",
    });
    expect(second.state.hostId).toBe("host_first00000001");
  });

  test("a corrupt file is a refusal, not a silent regeneration", () => {
    const path = tempState();
    ensureHostState({ path, uid: 1001, exclaveId: "ex_a", newHostId: sequenceHostIds() });
    writeFileSync(path, "{ not json");

    expect(() =>
      ensureHostState({ path, uid: 1002, exclaveId: "ex_b", newHostId: sequenceHostIds() }),
    ).toThrow(HostStateError);
    // The broken file is still there: overwriting it would mint a new hostId
    // and invalidate every grant already signed for the old one.
    expect(readFileSync(path, "utf8")).toBe("{ not json");
  });

  test("a schema-invalid file is refused too", () => {
    const path = tempState();
    ensureHostState({ path, uid: 1001, exclaveId: "ex_a", newHostId: sequenceHostIds() });
    writeFileSync(
      path,
      JSON.stringify({ v: 1, hostId: "short", allowedUids: [], allowedExclaves: [] }),
    );
    expect(() =>
      ensureHostState({ path, uid: 1002, exclaveId: "ex_b", newHostId: sequenceHostIds() }),
    ).toThrow(/host\.json is invalid/);
  });

  test("a live lock blocks the run and reports who holds it", () => {
    const path = tempState();
    ensureHostState({ path, uid: 1001, exclaveId: "ex_a", newHostId: sequenceHostIds() });
    // A lock file owned by this (alive) process.
    writeFileSync(`${path}.lock`, `${process.pid}\n`);

    let clock = 0;
    expect(() =>
      ensureHostState({
        path,
        uid: 1002,
        exclaveId: "ex_b",
        newHostId: sequenceHostIds(),
        // The waiter's clock jumps past the deadline on the first retry.
        now: () => (clock += 20_000),
        sleep: () => {},
      }),
    ).toThrow(/held by another --sudo-gate run/);
  });

  test("a lock left by a dead run is stolen", () => {
    const path = tempState();
    ensureHostState({ path, uid: 1001, exclaveId: "ex_a", newHostId: sequenceHostIds() });
    // pid 2^31-1 is not a live process on any realistic host.
    writeFileSync(`${path}.lock`, "2147483647\n");

    const outcome = ensureHostState({
      path,
      uid: 1002,
      exclaveId: "ex_b",
      newHostId: sequenceHostIds(),
    });
    expect(outcome.state.allowedUids).toEqual([1001, 1002]);
    // The lock is released on the way out.
    expect(() => statSync(`${path}.lock`)).toThrow();
  });

  test("a lock file with unreadable content is treated as abandoned", () => {
    const path = tempState();
    ensureHostState({ path, uid: 1001, exclaveId: "ex_a", newHostId: sequenceHostIds() });
    writeFileSync(`${path}.lock`, "");
    const outcome = ensureHostState({
      path,
      uid: 1002,
      exclaveId: "ex_b",
      newHostId: sequenceHostIds(),
    });
    expect(outcome.state.allowedUids).toEqual([1001, 1002]);
  });
});
