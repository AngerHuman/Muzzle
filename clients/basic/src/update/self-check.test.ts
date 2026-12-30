import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sha256File } from "@muzzle/node-kit/fs";
import { BUILD_VERSION } from "../version";
import { isSelfCheckInvocation, runSelfCheckInvocation, selfCheckPayload } from "./self-check";

/**
 * `--self-check` (`docs/design/self-update.md`): the one question the updater
 * asks a binary it downloaded but has not run. The contract is deliberately
 * small — one JSON line, exit 0 — so what matters here is the digest of the
 * file on disk, the version it reports and the exit code when it cannot answer.
 */

let dir: string;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "muzzle-self-check-"));
});

afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

function sha256(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

describe("isSelfCheckInvocation", () => {
  test("is true only when --self-check is among the arguments", () => {
    expect(isSelfCheckInvocation(["muzzle-mcp", "--self-check"])).toBe(true);
    expect(isSelfCheckInvocation(["--self-check"])).toBe(true);
    expect(isSelfCheckInvocation(["muzzle-mcp"])).toBe(false);
    expect(isSelfCheckInvocation([])).toBe(false);
    // A lookalike must not be mistaken for the flag.
    expect(isSelfCheckInvocation(["muzzle-mcp", "--self-check=1"])).toBe(false);
  });
});

describe("sha256File", () => {
  test("hashes the file on disk, streaming across chunks", async () => {
    // 3 MiB exceeds the 64 KiB read buffer, so the stream emits many chunks.
    const bytes = new Uint8Array(3 * 1024 * 1024);
    for (let index = 0; index < bytes.byteLength; index += 1) bytes[index] = index % 251;
    const path = join(dir, "blob");
    writeFileSync(path, bytes);

    expect(await sha256File(path)).toBe(sha256(bytes));
  });

  test("hashes an empty file to the empty digest", async () => {
    const path = join(dir, "empty");
    writeFileSync(path, "");
    expect(await sha256File(path)).toBe(
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    );
  });

  test("rejects when the file is missing", async () => {
    expect(sha256File(join(dir, "nope"))).rejects.toThrow();
  });
});

describe("selfCheckPayload", () => {
  test("reports ok, the requested version and the digest of that path", async () => {
    const path = join(dir, "candidate");
    const bytes = new TextEncoder().encode("not really a binary");
    writeFileSync(path, bytes);

    expect(await selfCheckPayload(path, "0.3.0")).toEqual({
      ok: true,
      version: "0.3.0",
      sha256: sha256(bytes),
    });
  });

  test("defaults to the running executable and its build version", async () => {
    const payload = await selfCheckPayload();

    expect(payload.ok).toBe(true);
    // `unknown` for a source checkout: the version is embedded at build time.
    expect(payload.version).toBe(BUILD_VERSION);
    expect(payload.sha256).toBe(sha256(readFileSync(process.execPath)));
  });
});

describe("runSelfCheckInvocation", () => {
  test("prints one JSON line and exits 0", async () => {
    const path = join(dir, "candidate");
    const bytes = new TextEncoder().encode("staged binary");
    writeFileSync(path, bytes);

    const lines: string[] = [];
    const original = console.log;
    console.log = (line: string) => void lines.push(line);
    let code: number;
    try {
      code = await runSelfCheckInvocation(path);
    } finally {
      console.log = original;
    }

    expect(code).toBe(0);
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0] ?? "")).toEqual({
      ok: true,
      version: expect.any(String),
      sha256: sha256(bytes),
    });
  });

  test("exits 1 and reports why when it cannot hash itself", async () => {
    const errors: string[] = [];
    const original = console.error;
    console.error = (line: string) => void errors.push(line);
    let code: number;
    try {
      code = await runSelfCheckInvocation(join(dir, "missing"));
    } finally {
      console.error = original;
    }

    expect(code).toBe(1);
    expect(errors).toHaveLength(1);
    expect(errors[0]).toContain("--self-check failed");
  });
});
