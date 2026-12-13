import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { JtiStore } from "./jti-store";

/**
 * The one-shot jti store. Expiry values are anchored to the real clock:
 * `JtiStore.open` prunes on open, so a jti whose `exp` is already past the
 * 300 s retention window would be swept before the test could claim it.
 */

const dirs: string[] = [];

function makeDbPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-jti-"));
  dirs.push(dir);
  // A nested directory: `open` must mkdir -p the parent.
  return join(dir, "data", "jti.db");
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** A well-formed `exp` for claims that must survive the prune-on-open sweep. */
function freshExpSec(): number {
  return Math.floor(Date.now() / 1000) + 3600;
}

describe("JtiStore", () => {
  test("the first claim is ok, the second is a replay", () => {
    const store = JtiStore.open(makeDbPath());
    const exp = freshExpSec();
    expect(store.claim("jti-1", exp, 500_000)).toEqual({ ok: true });
    expect(store.claim("jti-1", exp, 500_001)).toEqual({ ok: false, reason: "replayed" });
    // A different jti is unaffected by the replayed one.
    expect(store.claim("jti-2", exp, 500_002)).toEqual({ ok: true });
    store.close();
  });

  test("the replay protection survives close and reopen", () => {
    const path = makeDbPath();
    const exp = freshExpSec();
    const first = JtiStore.open(path);
    expect(first.claim("jti-1", exp, 500_000)).toEqual({ ok: true });
    first.close();

    const second = JtiStore.open(path);
    expect(second.claim("jti-1", exp, 600_000)).toEqual({ ok: false, reason: "replayed" });
    second.close();
  });

  test("prune deletes only exp < floor(now/1000) - 300 and returns the count", () => {
    const store = JtiStore.open(makeDbPath());
    // One fixed clock for the claims and the prune, so the cutoff is exact.
    const nowMs = Date.now();
    const nowSec = Math.floor(nowMs / 1000);
    const cutoffSec = nowSec - 300;
    store.claim("old", cutoffSec - 1, nowMs); // strictly past the margin
    store.claim("boundary", cutoffSec, nowMs); // exactly at it: strict "<" keeps it
    store.claim("fresh", cutoffSec + 1, nowMs);
    store.claim("future", nowSec + 3600, nowMs);

    expect(store.prune(nowMs)).toBe(1);
    // The pruned jti is spendable again; the kept ones stay spent.
    expect(store.claim("old", cutoffSec - 1, nowMs)).toEqual({ ok: true });
    expect(store.claim("boundary", cutoffSec, nowMs)).toEqual({ ok: false, reason: "replayed" });
    expect(store.claim("fresh", cutoffSec + 1, nowMs)).toEqual({ ok: false, reason: "replayed" });
    store.close();
  });

  test("prune on a fresh store is a no-op", () => {
    const store = JtiStore.open(makeDbPath());
    expect(store.prune(Date.now())).toBe(0);
    store.close();
  });

  test("the database file is pinned to 0600", () => {
    const path = makeDbPath();
    const store = JtiStore.open(path);
    expect(statSync(path).mode & 0o777).toBe(0o600);
    store.close();
  });

  test("pins the database directory and the WAL sidecars (F18)", () => {
    const path = makeDbPath();
    const store = JtiStore.open(path);
    // `makeDbPath` nests the database one level down, so `open()` creates the
    // parent: it must land 0700, not the umask-masked 0755 a mode-less
    // mkdir produces outside systemd.
    expect(statSync(dirname(path)).mode & 0o777).toBe(0o700);
    // The WAL sidecars carry the same 0600 as the database itself.
    expect(statSync(`${path}-wal`).mode & 0o777).toBe(0o600);
    expect(statSync(`${path}-shm`).mode & 0o777).toBe(0o600);
    store.close();
  });
});
