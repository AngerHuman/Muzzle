import { describe, expect, test } from "bun:test";
import { type AuditEntry, createAuditSink } from "./audit";

/**
 * The audit sink contract: one compact JSON line per entry, written
 * synchronously, never throwing, never carrying raw output or env values.
 */

const ENTRY: AuditEntry = {
  ts: "2026-12-11T12:00:00.000Z",
  event: "exec",
  hostId: "host_test",
  status: "ok",
  exclaveId: "ex_test",
  requestId: "sr_1",
  jti: "jti_1",
  callerUid: 1000,
  callerPid: 42,
  profile: "echo",
  execPath: "/bin/echo",
  binarySha256: "ab".repeat(32),
  // The digest of `["hi"]` (sha256 of "hi"): the raw arg stays out (F24).
  argvCount: 1,
  argvSha256: "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
  cwd: "/",
  exitCode: 0,
  signal: null,
  durationMs: 12,
  stdoutBytes: 3,
  stderrBytes: 0,
  outputSha256: "cd".repeat(32),
};

describe("createAuditSink", () => {
  test("writes exactly one compact JSON line with a trailing newline", () => {
    const lines: string[] = [];
    createAuditSink((line) => lines.push(line)).write(ENTRY);

    expect(lines).toHaveLength(1);
    const line = lines[0] ?? "";
    expect(line.endsWith("\n")).toBe(true);
    // Compact: exactly one newline, at the very end.
    expect(line.indexOf("\n")).toBe(line.length - 1);
    expect(line).toBe(`${JSON.stringify(ENTRY)}\n`);
  });

  test("the line parses back with every field preserved", () => {
    const lines: string[] = [];
    createAuditSink((line) => lines.push(line)).write(ENTRY);
    expect(JSON.parse(lines[0] ?? "")).toEqual(ENTRY);
  });

  test("omits keys whose values are undefined", () => {
    const lines: string[] = [];
    const partial: AuditEntry = {
      ts: ENTRY.ts,
      event: "refused",
      hostId: "host_test",
      status: "error",
      jti: undefined,
      exitCode: undefined,
      reason: "grant_replayed",
    };
    createAuditSink((line) => lines.push(line)).write(partial);

    const parsed = JSON.parse(lines[0] ?? "") as Record<string, unknown>;
    expect(parsed.reason).toBe("grant_replayed");
    expect("jti" in parsed).toBe(false);
    expect("exitCode" in parsed).toBe(false);
    expect(Object.keys(parsed).sort()).toEqual(["event", "hostId", "reason", "status", "ts"]);
  });

  test("never carries raw stdout/stderr or env values", () => {
    const lines: string[] = [];
    createAuditSink((line) => lines.push(line)).write(ENTRY);
    const parsed = JSON.parse(lines[0] ?? "") as Record<string, unknown>;
    expect("stdout" in parsed).toBe(false);
    expect("stderr" in parsed).toBe(false);
    expect("env" in parsed).toBe(false);
    // The raw argv is gone too: only the count and the digest survive (F24).
    expect("argv" in parsed).toBe(false);
    expect(parsed.argvCount).toBe(1);
    // Only sizes and the hash of the output survive.
    expect(parsed.stdoutBytes).toBe(3);
    expect(parsed.stderrBytes).toBe(0);
    expect(parsed.outputSha256).toBe("cd".repeat(32));
  });

  test("a custom writer receives each line synchronously", () => {
    const seen: string[] = [];
    const sink = createAuditSink((line) => seen.push(line));
    sink.write(ENTRY);
    sink.write({ ...ENTRY, event: "cancelled", status: "cancelled" });

    expect(seen).toHaveLength(2);
    expect((JSON.parse(seen[1] ?? "") as { event: string }).event).toBe("cancelled");
  });

  test("a throwing writer never escapes write()", () => {
    const sink = createAuditSink(() => {
      throw new Error("broken pipe");
    });
    expect(() => sink.write(ENTRY)).not.toThrow();
  });

  test("the default sink writes one JSON line to process.stderr", () => {
    const writes: string[] = [];
    const stderr = process.stderr;
    const original = stderr.write;
    stderr.write = ((chunk: string | Uint8Array): boolean => {
      writes.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
      return true;
    }) as typeof original;
    try {
      createAuditSink().write(ENTRY);
    } finally {
      stderr.write = original;
    }

    expect(writes).toHaveLength(1);
    expect((writes[0] ?? "").endsWith("\n")).toBe(true);
    expect(JSON.parse(writes[0] ?? "")).toEqual(ENTRY);
  });

  test("the default sink survives a throwing stderr", () => {
    const stderr = process.stderr;
    const original = stderr.write;
    stderr.write = (() => {
      throw new Error("EBADF");
    }) as typeof original;
    try {
      expect(() => createAuditSink().write(ENTRY)).not.toThrow();
    } finally {
      stderr.write = original;
    }
  });
});
