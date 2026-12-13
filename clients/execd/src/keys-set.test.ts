import { afterEach, describe, expect, test } from "bun:test";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { grantKeysJson } from "@muzzle/protocol/daemon-unit";
import { runKeysSet } from "./keys-set";
import type { ExecResult } from "./status";

/**
 * Rotation is the one write path the operator drives by hand, and the file it
 * writes is what the daemon trusts to sign grants for. These tests pin the
 * three contract points: the candidate is validated with the daemon's own
 * loader, the target is replaced atomically as `0644`, and the daemon is
 * reloaded (or the run fails loudly with the file already in place).
 */

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-keys-"));
  dirs.push(dir);
  return dir;
}

/** A valid `grant-keys.json` with one ed25519 key, plus its kid. */
function writeKeys(path: string): string {
  const { publicKey } = generateKeyPairSync("ed25519");
  const der = publicKey.export({ type: "spki", format: "der" });
  const kid = createHash("sha256").update(der).digest("hex").slice(0, 16);
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  writeFileSync(
    path,
    `${JSON.stringify({ v: 1, keys: [{ kid, alg: "ed25519", pubPem }] }, null, 2)}\n`,
  );
  return kid;
}

function recorder(): { calls: string[][]; exec: (argv: string[]) => ExecResult } {
  const calls: string[][] = [];
  return {
    calls,
    exec: (argv) => {
      calls.push(argv);
      return { status: 0, stdout: "", stderr: "" };
    },
  };
}

function run(
  options: { sourcePath: string; targetPath: string },
  deps: Parameters<typeof runKeysSet>[1] = {},
): { code: number; out: string[]; err: string[] } {
  const out: string[] = [];
  const err: string[] = [];
  const code = runKeysSet(options, {
    getuid: () => 0,
    enforcePermissions: false,
    out: (line) => out.push(line),
    err: (line) => err.push(line),
    ...deps,
  });
  return { code, out, err };
}

describe("runKeysSet", () => {
  test("validates, writes canonically and reloads the daemon", () => {
    const dir = tempDir();
    const sourcePath = join(dir, "rotated.json");
    const targetPath = join(dir, "etc", "grant-keys.json");
    const kid = writeKeys(sourcePath);
    const exec = recorder();

    const result = run({ sourcePath, targetPath }, { exec: exec.exec });

    expect(result.code).toBe(0);
    expect(result.err).toEqual([]);
    expect(result.out.join("\n")).toContain(kid);
    expect(readFileSync(targetPath, "utf8")).toBe(
      grantKeysJson([{ kid, alg: "ed25519", pubPem: readPem(sourcePath) }]),
    );
    expect(exec.calls).toEqual([["systemctl", "reload", "muzzle-execd"]]);
    // `0644`: root-owned and readable by the daemon, never writable by others.
    expect(statSync(targetPath).mode & 0o777).toBe(0o644);
  });

  test("a candidate that does not validate is refused and nothing is written", () => {
    const dir = tempDir();
    const sourcePath = join(dir, "broken.json");
    const targetPath = join(dir, "grant-keys.json");
    writeFileSync(
      sourcePath,
      JSON.stringify({ v: 1, keys: [{ kid: "deadbeefdeadbeef", alg: "ed25519", pubPem: "nope" }] }),
    );
    const exec = recorder();

    const result = run({ sourcePath, targetPath }, { exec: exec.exec });

    expect(result.code).toBe(1);
    expect(result.err[0]).toContain("refused");
    expect(result.err[0]).toContain("Nothing was written");
    expect(() => readFileSync(targetPath, "utf8")).toThrow();
    expect(exec.calls).toEqual([]);
  });

  test("a non-root-owned candidate is refused by the daemon's own file rule", () => {
    const dir = tempDir();
    const sourcePath = join(dir, "keys.json");
    writeKeys(sourcePath);

    // Default `enforcePermissions`: the file must be `root`-owned, which a
    // non-root test can never produce — hence this is the real refusal path.
    const result = run(
      { sourcePath, targetPath: join(dir, "grant-keys.json") },
      { enforcePermissions: true },
    );

    expect(result.code).toBe(1);
    expect(result.err[0]).toContain("must be owned by root");
  });

  test("a symlinked candidate is refused even when permissions are not enforced", () => {
    const dir = tempDir();
    const real = join(dir, "real.json");
    const link = join(dir, "link.json");
    writeKeys(real);
    symlinkSync(real, link);

    const result = run({ sourcePath: link, targetPath: join(dir, "grant-keys.json") });

    expect(result.code).toBe(1);
    expect(result.err[0]).toContain("must be a regular file");
  });

  test("a failed reload keeps the file and says the daemon is still on the old set", () => {
    const dir = tempDir();
    const sourcePath = join(dir, "keys.json");
    const targetPath = join(dir, "grant-keys.json");
    const kid = writeKeys(sourcePath);

    const result = run(
      { sourcePath, targetPath },
      {
        exec: () => ({ status: 1, stdout: "", stderr: "Unit muzzle-execd.service not found." }),
      },
    );

    expect(result.code).toBe(1);
    expect(result.out.join("\n")).toContain(kid);
    expect(readFileSync(targetPath, "utf8")).toContain(kid);
    expect(result.err[0]).toContain("still on the");
    expect(result.err[0]).toContain("Unit muzzle-execd.service not found.");
  });

  test("an empty key set is allowed and labelled as the deny-all shape", () => {
    const dir = tempDir();
    const sourcePath = join(dir, "empty.json");
    const targetPath = join(dir, "grant-keys.json");
    writeFileSync(sourcePath, JSON.stringify({ v: 1, keys: [] }));
    const exec = recorder();

    const result = run({ sourcePath, targetPath }, { exec: exec.exec });

    expect(result.code).toBe(0);
    expect(readFileSync(targetPath, "utf8")).toContain('"keys": []');
    expect(result.out.join("\n")).toContain("none (deny-all");
    expect(result.err.join("\n")).toContain("WARNING");
  });

  test("refuses to run as a non-root user before touching anything", () => {
    const dir = tempDir();
    const sourcePath = join(dir, "keys.json");
    const targetPath = join(dir, "grant-keys.json");
    writeKeys(sourcePath);
    const exec = recorder();

    const result = run({ sourcePath, targetPath }, { exec: exec.exec, getuid: () => 1000 });

    expect(result.code).toBe(1);
    expect(result.err[0]).toContain("re-run it with sudo");
    expect(() => readFileSync(targetPath, "utf8")).toThrow();
    expect(exec.calls).toEqual([]);
  });

  test("a rotation replaces the whole set instead of appending", () => {
    const dir = tempDir();
    const sourcePath = join(dir, "keys.json");
    const targetPath = join(dir, "grant-keys.json");
    writeFileSync(targetPath, JSON.stringify({ v: 1, keys: [] }));
    const kid = writeKeys(sourcePath);

    const result = run({ sourcePath, targetPath }, { exec: recorder().exec });

    expect(result.code).toBe(0);
    const written = JSON.parse(readFileSync(targetPath, "utf8")) as { keys: { kid: string }[] };
    expect(written.keys.map((key) => key.kid)).toEqual([kid]);
  });
});

function readPem(path: string): string {
  const parsed = JSON.parse(readFileSync(path, "utf8")) as { keys: { pubPem: string }[] };
  return parsed.keys[0]?.pubPem ?? "";
}
