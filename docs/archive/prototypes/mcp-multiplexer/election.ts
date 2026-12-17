/**
 * Owner/proxy election for the unprivileged MCP multiplexer
 * (design: docs/design/mcp-multiplexer.md §3.2, Task 3).
 *
 * Invariant: a LIVE socket is never unlinked. The socket file is removed only
 * when a probe gets ECONNREFUSED (the previous owner died without unlinking)
 * and `lstat` confirms the path really is a socket. The listener itself is
 * created through the injected `listen` callback, because `Bun.listen` fixes
 * its handlers at bind time; `electRole` never opens the proxy socket either
 * (`Bun.connect` fixes handlers at connect time — `runProxy` opens its own).
 */

import { lstatSync, unlinkSync } from "node:fs";

import type { ListenResult } from "./types";

export type ElectionResult =
  | { role: "owner" }
  | { role: "proxy" }
  | { role: "unavailable"; reason: string };

/** What a single connect probe against the socket path reported. */
type ProbeOutcome = "alive" | "econnrefused" | "enoent" | "timeout" | "error";

const DEFAULT_MAX_ROUNDS = 3;
const DEFAULT_CONNECT_TIMEOUT_MS = 500;
const BASE_BACKOFF_MS = 50;

/** Maps a connect error to the probe vocabulary (string code, then errno). */
function mapConnectError(error: unknown): "econnrefused" | "enoent" | "error" {
  const err = error as { code?: unknown; errno?: unknown } | null | undefined;
  const code = typeof err?.code === "string" ? err.code : undefined;
  const errno = typeof err?.errno === "number" ? err.errno : undefined;
  if (code === "ENOENT" || code === "ENOTDIR" || errno === -2 || errno === -20) return "enoent";
  if (code === "ECONNREFUSED" || errno === -111) return "econnrefused";
  return "error";
}

/**
 * Connects to `socketPath` and reports what is (not) listening at it. The
 * probe socket is ended on success; the default timeout is 500 ms.
 *
 * The losing connect is still handled (`end()` on a late socket, swallow a
 * late rejection), so a timed-out probe never leaks the socket nor raises an
 * unhandled rejection. The timeout timer is unref'd: a probe that already
 * resolved must not keep the event loop alive until the timeout fires.
 */
export async function probeSocket(
  socketPath: string,
  timeoutMs: number = DEFAULT_CONNECT_TIMEOUT_MS,
): Promise<ProbeOutcome> {
  const connect = Bun.connect({ unix: socketPath, socket: { data() {} } });
  const settled = connect.then(
    (socket) => {
      socket.end();
      return "alive" as const;
    },
    (error: unknown) => ({ error }),
  );
  const timeout = new Promise<"timeout">((resolve) => {
    const timer = setTimeout(() => resolve("timeout"), timeoutMs);
    timer.unref();
  });

  const outcome = await Promise.race([settled, timeout]);
  if (outcome === "alive") return "alive";
  if (outcome === "timeout") return "timeout";
  return mapConnectError(outcome.error);
}

/**
 * Unlinks the socket file only when it is a stale socket: `lstat` must
 * confirm the path is a socket (never follow into a replaced regular file).
 * Returns true when this call removed it; a concurrent remover is fine.
 */
function removeStaleSocket(socketPath: string): boolean {
  try {
    if (!lstatSync(socketPath).isSocket()) return false;
  } catch {
    return false; // vanished between probe and lstat
  }
  try {
    unlinkSync(socketPath);
    return true;
  } catch {
    return false; // a concurrent instance already removed it
  }
}

/**
 * Runs the election loop (design §3.2): probe the socket, become a proxy
 * when an owner is alive, or atomically claim it (`listen`) when the path is
 * free or stale. `EADDRINUSE` means another instance won the bind race: back
 * off and retry — the next round probes the fresh live socket and returns
 * `proxy`. After `maxRounds` (default 3) the election gives up and the
 * caller applies its fallback policy.
 */
export async function electRole(options: {
  socketPath: string;
  log: (msg: string) => void;
  listen: (socketPath: string) => ListenResult;
  maxRounds?: number;
  connectTimeoutMs?: number;
}): Promise<ElectionResult> {
  const { socketPath, log, listen } = options;
  const maxRounds = options.maxRounds ?? DEFAULT_MAX_ROUNDS;
  const connectTimeoutMs = options.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;

  for (let round = 0; round < maxRounds; round++) {
    const probe = await probeSocket(socketPath, connectTimeoutMs);

    if (probe === "alive") {
      // An owner is listening; `runProxy` opens its own socket with the
      // handlers it needs.
      return { role: "proxy" };
    }

    if (probe === "econnrefused" && removeStaleSocket(socketPath)) {
      log(`removed stale socket ${socketPath}`);
    }

    if (probe === "enoent" || probe === "econnrefused") {
      const listened = listen(socketPath);
      if (listened.ok) return { role: "owner" };
      if (listened.code !== "EADDRINUSE") {
        // EACCES, EROFS, ENAMETOOLONG, etc. — fatal for the UDS.
        log(`listen failed (${listened.code}): ${listened.error}`);
        return { role: "unavailable", reason: listened.error };
      }
      // EADDRINUSE: another instance won the bind race; the next round
      // probes its fresh live socket and becomes a proxy.
    }

    // "timeout"/"error": the socket file is kept (the owner may be alive but
    // loaded); EADDRINUSE: retry after backoff.
    log(`socket not claimable (probe=${probe}, round ${round + 1}/${maxRounds}); retrying`);
    await Bun.sleep(BASE_BACKOFF_MS * (round + 1) + Math.floor(Math.random() * 100));
  }

  const reason = "election did not converge";
  log(`${reason} after ${maxRounds} rounds`);
  return { role: "unavailable", reason };
}
