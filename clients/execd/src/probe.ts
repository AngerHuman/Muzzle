/**
 * The smallest possible client of `muzzle-execd`'s own UDS: one `probe`, one
 * answer, one exit code.
 *
 * It exists for `muzzle-execd status`. The daemon admits exactly the uids in
 * `host.json` (`SO_PEERCRED`), so root — the operator running `status` — can
 * never prove the gate works by connecting itself; the honest check is to
 * *become* an allowed uid for one connection. `status` therefore spawns
 * `sudo -n -u #<uid> <this binary> --probe --socket <path>` (or `runuser`), and
 * this module is what `--probe` runs.
 *
 * Deliberately not `clients/basic/src/execd/client.ts`: that client carries
 * prepare/exec/cancel, grant plumbing and abort semantics, and the executor
 * must not link the agent package. `probe` takes no params and its result is
 * guarded by `isExecdProbeResult`, so there is nothing to keep in sync beyond
 * the frame shape the protocol package already owns.
 */

import { connect, type Socket } from "node:net";
import {
  type ExecdProbeResult,
  encodeExecdRequest,
  isExecdProbeResult,
} from "@muzzle/protocol/execd";

/** How long one probe may take end to end (connect + answer). */
export const PROBE_TIMEOUT_MS = 2_000;

/**
 * What one probe learned. `ok: false` never throws: an unreachable socket and
 * an executor verdict (`peer_unauthorized`, `protocol_mismatch`) are both
 * diagnostics the operator reads, and they read differently — hence `reason`.
 */
export type ProbeOutcome = { ok: true; result: ExecdProbeResult } | { ok: false; reason: string };

/**
 * One NDJSON `probe` against `socketPath`. Resolves with the executor's answer
 * or with the reason it did not arrive; it never rejects, so a caller can
 * report every allowed uid without a try/catch per uid.
 */
export function probeSocket(
  socketPath: string,
  timeoutMs: number = PROBE_TIMEOUT_MS,
): Promise<ProbeOutcome> {
  return new Promise<ProbeOutcome>((resolve) => {
    let settled = false;
    let buffer = "";
    let socket: Socket | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const finish = (outcome: ProbeOutcome): void => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      socket?.destroy();
      resolve(outcome);
    };

    try {
      socket = connect(socketPath);
    } catch (error) {
      // A path the kernel rejects outright (too long, wrong type) is a
      // diagnostic, not a crash: `status` reports it per uid.
      finish({ ok: false, reason: error instanceof Error ? error.message : String(error) });
      return;
    }
    timer = setTimeout(() => finish({ ok: false, reason: "timed out" }), timeoutMs);

    socket.on("error", (error: NodeJS.ErrnoException) => {
      finish({ ok: false, reason: error.code ?? error.message });
    });
    socket.on("end", () => finish({ ok: false, reason: "connection closed before an answer" }));
    socket.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      const newline = buffer.indexOf("\n");
      if (newline === -1) return;
      const line = buffer.slice(0, newline);
      let frame: unknown;
      try {
        frame = JSON.parse(line);
      } catch {
        finish({ ok: false, reason: "malformed response" });
        return;
      }
      if (typeof frame !== "object" || frame === null) {
        finish({ ok: false, reason: "malformed response" });
        return;
      }
      const record = frame as Record<string, unknown>;
      if (record.ok === false) {
        const code = typeof record.code === "string" ? record.code : "internal_error";
        const message = typeof record.message === "string" ? record.message : "refused";
        finish({ ok: false, reason: `${code}: ${message}` });
        return;
      }
      if (!isExecdProbeResult(record.result)) {
        finish({ ok: false, reason: "malformed probe result" });
        return;
      }
      finish({ ok: true, result: record.result });
    });
    socket.on("connect", () => {
      // Shared frame encoder (0.10.14 T44). The read side above stays local:
      // this probe is an event-based FIRST-frame read with no byte cap,
      // unlike the agent client's capped async-iterator loop.
      socket.write(encodeExecdRequest(1, "probe", {}));
    });
  });
}
