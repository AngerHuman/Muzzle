import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { probeSocket } from "./probe";

/**
 * The probe client is exercised against a real Unix domain socket speaking the
 * NDJSON contract: the frames are the ones `server.ts` writes (`encodeExecdOk` /
 * `encodeExecdError` shapes), so a change to either side breaks a test here
 * instead of a host diagnosis.
 */

const dirs: string[] = [];
const servers: Server[] = [];

afterEach(() => {
  for (const server of servers.splice(0)) server.close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function socketPath(): string {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-probe-"));
  dirs.push(dir);
  return join(dir, "exec.sock");
}

/** Starts a one-connection UDS that answers whatever `answer` returns. */
async function serve(path: string, answer: (request: string) => string | null): Promise<void> {
  const server = createServer((socket) => {
    let buffer = "";
    socket.on("data", (chunk) => {
      buffer += chunk.toString("utf8");
      const newline = buffer.indexOf("\n");
      if (newline === -1) return;
      const reply = answer(buffer.slice(0, newline));
      if (reply !== null) socket.write(reply);
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(path, resolve));
}

const probeResult = {
  available: true,
  version: "2.0.0",
  os: "linux",
  arch: "x64",
  hostId: "host_0194f0c0-1111-7222-8333-444455556666",
  pinnedGrantKids: ["a1b2c3d4e5f60708"],
  callerUid: 1001,
};

describe("probeSocket", () => {
  test("reads one probe answer from a live socket", async () => {
    const path = socketPath();
    await serve(path, (request) => {
      const frame = JSON.parse(request) as { id: number; op: string };
      expect(frame.op).toBe("probe");
      return `${JSON.stringify({ id: frame.id, ok: true, result: probeResult })}\n`;
    });

    const outcome = await probeSocket(path);
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    expect(outcome.result.version).toBe("2.0.0");
    expect(outcome.result.callerUid).toBe(1001);
  });

  test("surfaces an executor refusal as its code and message", async () => {
    const path = socketPath();
    await serve(
      path,
      () =>
        `${JSON.stringify({
          id: 1,
          ok: false,
          code: "protocol_mismatch",
          message: "unsupported client version",
          retryable: false,
        })}\n`,
    );

    const outcome = await probeSocket(path);
    expect(outcome).toEqual({ ok: false, reason: "protocol_mismatch: unsupported client version" });
  });

  test("rejects a malformed frame and a non-probe result", async () => {
    const garbage = socketPath();
    await serve(garbage, () => "not json\n");
    expect(await probeSocket(garbage)).toEqual({ ok: false, reason: "malformed response" });

    const wrongResult = socketPath();
    await serve(wrongResult, () => `${JSON.stringify({ id: 1, ok: true, result: { nope: 1 } })}\n`);
    expect(await probeSocket(wrongResult)).toEqual({ ok: false, reason: "malformed probe result" });
  });

  test("an absent socket is a reason, not a throw", async () => {
    const outcome = await probeSocket(join(tmpdir(), "muzzle-no-such.sock"));
    expect(outcome.ok).toBe(false);
    if (outcome.ok) return;
    expect(outcome.reason).toBe("ENOENT");
  });

  test("a silent peer times out", async () => {
    const path = socketPath();
    await serve(path, () => null);
    const outcome = await probeSocket(path, 150);
    expect(outcome).toEqual({ ok: false, reason: "timed out" });
  });
});
