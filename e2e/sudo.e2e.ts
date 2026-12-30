import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { join } from "node:path";
import type { SudoSigningKeysResponse } from "@muzzle/protocol/admin";
import { ExecdError } from "../clients/basic/src/execd/client";
import { RootExecd, rootAvailable, socketMarkerPattern, unameGrant } from "./helpers/execd";
import { McpProcess } from "./helpers/mcp";
import { type BuiltExclave, E2eServer } from "./helpers/server";

/**
 * Phase 5 sudo E2E.
 *
 * - A1 always runs: a compiled client with no `muzzle-execd` reports
 *   `executor.available=false`. On Linux the operator can still open the gate
 *   before execd exists (the bootstrap the secret-free installer mints its
 *   download token against); grants stay fail-closed and secrets keep working.
 *   Its Linux-only assertions (the os attestation, the `sudo_exec` tool) are
 *   guarded by `process.platform` — the tool does not exist elsewhere (F88).
 * - The real-root suite runs only where `sudo -n true` works. It starts the
 *   *compiled* `muzzle-execd` as root with real `0644 root:root` config, so
 *   `SO_PEERCRED`, the `0750`/`0660` socket, grant verification and the
 *   `sudo_exec` pipeline are exercised end to end. Every case goes through
 *   `rootTest`, which counts registrations, skips and actual executions and
 *   prints an explicit run/skip summary, so CI evidence cannot look like a
 *   suite that never loaded; `MUZZLE_E2E_REQUIRE_ROOT=1` fails instead of
 *   skipping (F89).
 *
 * Replay/policy tests sign grants with the Hub's own key file (the same bytes
 * `server/.../signing.ts` signs) and speak the UDS directly, because a grant
 * that goes through `sudo_exec` is deliberately spent by the time the agent
 * sees its result.
 */

const SETUP_TIMEOUT = 90_000;
const TEST_TIMEOUT = 30_000;
const uid = process.getuid?.() ?? -1;

const children = new Set<McpProcess>();
process.on("exit", () => {
  for (const child of children) child.killNow();
});

function spawnClient(
  binaryPath: string,
  options: { socketPath?: string; runtimeDir: string },
): McpProcess {
  // 0.10.10: a spawned binary enrolls on first run and WRITES its identity
  // into its runtime dir — keep that inside the e2e temp dir, never the real
  // $HOME. (runtimePaths appends the exclave id under MUZZLE_RUNTIME_DIR.)
  const child = new McpProcess(binaryPath, {
    MUZZLE_RUNTIME_DIR: options.runtimeDir,
    ...(options.socketPath === undefined ? {} : { MUZZLE_EXECD_SOCKET: options.socketPath }),
  });
  children.add(child);
  return child;
}

async function stopClient(child: McpProcess): Promise<void> {
  children.delete(child);
  await child.stop().catch(() => {});
}

async function waitFor(
  condition: () => Promise<boolean> | boolean,
  timeoutMs = 10_000,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await condition()) return;
    await Bun.sleep(50);
  }
  throw new Error("condition not met before the deadline");
}

async function signingKeys(server: E2eServer): Promise<SudoSigningKeysResponse> {
  const response = await server.api("/api/sudo/signing-keys");
  if (response.status !== 200) {
    throw new Error(`signing-keys: ${response.status} ${await response.text()}`);
  }
  return (await response.json()) as SudoSigningKeysResponse;
}

describe("A1: unprivileged client without muzzle-execd", () => {
  let server: E2eServer;
  let built: BuiltExclave;
  let client: McpProcess;

  beforeAll(async () => {
    server = await E2eServer.start();
    await server.createSecret({
      key: "e2e_plain",
      value: "plain",
      modes: { plain: true, inject: false, browser: false },
    });
    built = await server.buildExclave("noexecd");
    client = spawnClient(built.binaryPath, { runtimeDir: join(server.dir, "runtime") });
    await client.initialize();
    await server.waitForConnected(built.exclaveId);
  }, SETUP_TIMEOUT);

  afterAll(async () => {
    if (client) await stopClient(client);
    await server?.dispose();
  }, SETUP_TIMEOUT);

  test(
    "posture reports no executor; the gate bootstrap opens it on Linux",
    async () => {
      await waitFor(async () => {
        const record = await server.exclave(built.exclaveId);
        return record.sudo?.posture?.executor.available === false;
      });

      const record = await server.exclave(built.exclaveId);
      expect(record.sudo?.enabled).toBe(false);
      const enable = await server.api(`/api/exclaves/${built.exclaveId}/sudo`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: true }),
      });
      // F88: the os attestation and the `sudo_exec` tool are Linux-only — the
      // tool is absent from `tools/list` elsewhere. On Linux the bootstrap
      // opens the gate before execd exists (the installer mints its token over
      // mTLS against this flag; grants stay fail-closed — the next test); a
      // non-Linux target can never become elevatable, so it stays closed.
      if (process.platform === "linux") {
        expect(record.sudo?.posture?.os).toBe("linux");
        const tools = await client.toolsList();
        expect(tools.map((tool) => tool.name)).toContain("sudo_exec");
        expect(enable.status).toBe(200);
        const opened = await server.exclave(built.exclaveId);
        expect(opened.sudo?.enabled).toBe(true);
        expect(opened.sudo?.posture?.executor.available).toBe(false);
      } else {
        expect(enable.status).toBe(409);
      }
    },
    TEST_TIMEOUT,
  );

  test(
    "sudo_exec refuses locally with the gate open; secrets keep working",
    async () => {
      // F88: `sudo_exec` only exists on Linux; elsewhere the call would fail
      // with "Tool sudo_exec not found" before the gate is ever consulted.
      if (process.platform === "linux") {
        // The previous test opened the gate (bootstrap); the session learns it
        // via the pushed `sudo.state` event. Poll until the refusal is
        // `execd_unavailable` — the fail-closed proof: an open gate without
        // execd grants nothing.
        await waitFor(async () => {
          try {
            await client.callTool("sudo_exec", { command: "uname", args: ["-a"], reason: "e2e" });
            return false;
          } catch (error) {
            return /execd_unavailable/.test((error as Error).message);
          }
        });
      }

      const text = await client.callTool("get_plain_secret", { key: "e2e_plain" });
      expect(text).toBe("plain");
      await client.ping();
    },
    TEST_TIMEOUT,
  );
});

/**
 * F89: the root suite's skip must be visible. `rootAvailable()` spawns
 * `sudo -n` (and stats `/run/systemd`) per call, so the answer is cached
 * once; `MUZZLE_E2E_REQUIRE_ROOT=1` — the release gate — turns the skip
 * into a failure instead of a silent pass.
 */
let rootReadyCache: boolean | undefined;
function rootReady(): boolean {
  if (rootReadyCache !== undefined) return rootReadyCache;
  try {
    rootReadyCache = rootAvailable();
  } catch {
    // A host where `sudo` is not even on PATH fails the same way as one
    // where `sudo -n` needs a password: the suite skips (F89), it does not
    // crash at collection time.
    rootReadyCache = false;
  }
  return rootReadyCache;
}

/** Root-suite cases registered on this host (F89). */
let registeredRootCases = 0;
/** Root-suite cases skipped on this host, counted for the run log (F89). */
let skippedRootCases = 0;
/** Root-suite cases whose body actually executed — the run evidence (F89). */
let executedRootCases = 0;

/**
 * One root-suite case: a real test where `sudo -n` + a systemd scope exist,
 * a counted skip where they do not. The counters let a rootless host tell
 * "0 of N ran" apart from "the suite never loaded" (F89).
 */
function rootTest(name: string, fn: () => Promise<void> | void, timeoutMs: number): void {
  registeredRootCases += 1;
  if (rootReady()) {
    test(
      name,
      async () => {
        executedRootCases += 1;
        await fn();
      },
      timeoutMs,
    );
  } else {
    skippedRootCases += 1;
    test.skip(name, fn, timeoutMs);
  }
}

/**
 * F89: the suite is registered unconditionally so its skip decisions happen
 * at module level — a `describe.skip` callback would run too late for the
 * counter log below. `beforeAll` only registers where root actually runs;
 * every case goes through `rootTest`, which counts the skips.
 */
describe("B: real root muzzle-execd + real Hub", () => {
  let server: E2eServer;
  let built: BuiltExclave;
  let execd: RootExecd;
  let client: McpProcess;
  let keys: SudoSigningKeysResponse;

  if (rootReady()) {
    beforeAll(async () => {
      server = await E2eServer.start();
      await server.createSecret({
        key: "e2e_plain",
        value: "root-suite-plain",
        modes: { plain: true, inject: false, browser: false },
      });
      built = await server.buildExclave("rootsudo");
      keys = await signingKeys(server);
      execd = await RootExecd.start({
        grantKeysJson: keys.grantKeysJson,
        exclaveId: built.exclaveId,
        allowedUid: uid,
      });

      client = spawnClient(built.binaryPath, {
        socketPath: execd.socketPath,
        runtimeDir: join(server.dir, "runtime"),
      });
      await client.initialize();
      await server.waitForConnected(built.exclaveId);
      await waitFor(async () => {
        const record = await server.exclave(built.exclaveId);
        return record.sudo?.posture?.executor.available === true;
      });

      // Enable after the posture is attested. The live session picks the gate
      // up through the pushed `sudo.state` event — no client restart: retry
      // `sudo_exec` until the push has landed (the first success also proves
      // the flag is live on the admitted tunnel).
      const enable = await server.api(`/api/exclaves/${built.exclaveId}/sudo`, {
        method: "PATCH",
        body: JSON.stringify({ enabled: true }),
      });
      expect(enable.status).toBe(200);
      await waitFor(async () => {
        try {
          const text = await client.callTool("sudo_exec", {
            command: "uname",
            args: ["-a"],
            reason: "e2e live gate open",
            timeoutMs: 10_000,
          });
          return (JSON.parse(text) as { exitCode: number }).exitCode === 0;
        } catch {
          // The event has not landed yet: the local gate still answers
          // `sudo_disabled`. Retry until the deadline.
          return false;
        }
      }, 5_000);
    }, SETUP_TIMEOUT);
  }

  afterAll(async () => {
    if (client) await stopClient(client);
    await execd?.stop();
    await server?.dispose();
    // F89 run evidence: how many root cases actually executed on this host,
    // printed after the suite so CI logs cannot mistake a skip for a pass.
    console.error(
      `[muzzle-e2e] sudo root suite summary: ${executedRootCases} of ${registeredRootCases} ` +
        `root case(s) executed, ${skippedRootCases} skipped`,
    );
  }, SETUP_TIMEOUT);

  rootTest(
    "full auto-approve cycle, audit row reported after report",
    async () => {
      const text = await client.callTool("sudo_exec", {
        command: "uname",
        args: ["-a"],
        reason: "e2e full cycle",
        timeoutMs: 10_000,
      });
      const result = JSON.parse(text) as { exitCode: number; stdout: string };
      expect(result.exitCode).toBe(0);
      expect(result.stdout).toContain("Linux");

      const db = new Database(join(server.dir, "muzzle.db"));
      try {
        // 0.10.0 PR 2: the audit lives in operations + sudo_executions; the
        // signed grant is never stored (the projection has no grant columns).
        const execColumns = (
          db.query("PRAGMA table_info(sudo_executions)").all() as { name: string }[]
        ).map((column) => column.name);
        expect(execColumns).not.toContain("grant_payload_b64");
        expect(execColumns).not.toContain("grant_sig_b64");

        let row:
          | {
              status: string;
              decision_actor: string | null;
              exit_code: number | null;
              reported_at: string | null;
              output_sha256: string | null;
            }
          | undefined;
        await waitFor(() => {
          row =
            (db
              .query(
                `SELECT o.status, o.decision_actor, e.exit_code, e.reported_at, e.output_sha256
                   FROM operations o JOIN sudo_executions e ON e.operation_id = o.id
                  WHERE o.exclave_id = ? ORDER BY o.created_at DESC LIMIT 1`,
              )
              .get(built.exclaveId) as typeof row) ?? undefined;
          return row?.reported_at != null;
        });
        // The sync `always` path is born consumed with the policy actor.
        expect(row?.status).toBe("consumed");
        expect(row?.decision_actor).toBe("policy:always");
        expect(row?.exit_code).toBe(0);
        expect(row?.output_sha256).not.toBeNull();
      } finally {
        db.close();
      }
    },
    TEST_TIMEOUT,
  );

  rootTest(
    "a Hub-signed grant is one-shot on the real UDS",
    async () => {
      const now = Math.floor(Date.now() / 1000);
      const grant = await unameGrant(execd, server.dir, keys, built.exclaveId, uid, {
        requestId: `sr_e2e_replay_${now}`,
      });

      const first = await execd.client.exec(grant, 10_000);
      expect(first.stdout).toContain("Linux");

      let replay: unknown;
      try {
        await execd.client.exec(grant, 10_000);
      } catch (error) {
        replay = error;
      }
      expect(replay).toBeInstanceOf(ExecdError);
      expect((replay as ExecdError).code).toBe("grant_replayed");
    },
    TEST_TIMEOUT,
  );

  rootTest(
    "a swapped binary is refused before exec",
    async () => {
      const now = Math.floor(Date.now() / 1000);
      const grant = await unameGrant(execd, server.dir, keys, built.exclaveId, uid, {
        requestId: `sr_e2e_changed_${now}`,
        // A hash the file cannot have: the executor must refuse before exec.
        binarySha256: "0".repeat(64),
      });

      let changed: unknown;
      try {
        await execd.client.exec(grant, 10_000);
      } catch (error) {
        changed = error;
      }
      expect(changed).toBeInstanceOf(ExecdError);
      expect((changed as ExecdError).code).toBe("binary_changed");
    },
    TEST_TIMEOUT,
  );

  rootTest(
    "a restart keeps the jti replay guard",
    async () => {
      const scratch = await RootExecd.start({
        grantKeysJson: keys.grantKeysJson,
        exclaveId: built.exclaveId,
        allowedUid: uid,
      });
      try {
        const grant = await unameGrant(scratch, server.dir, keys, built.exclaveId, uid);
        const first = await scratch.client.exec(grant, 10_000);
        expect(first.stdout).toContain("Linux");

        await scratch.restart();

        let replay: unknown;
        try {
          await scratch.client.exec(grant, 10_000);
        } catch (error) {
          replay = error;
        }
        expect(replay).toBeInstanceOf(ExecdError);
        expect((replay as ExecdError).code).toBe("grant_replayed");
      } finally {
        await scratch.stop();
      }
    },
    TEST_TIMEOUT,
  );

  rootTest(
    "a uid outside allowedUids gets no answer",
    async () => {
      const refused = await RootExecd.start({
        grantKeysJson: keys.grantKeysJson,
        exclaveId: built.exclaveId,
        allowedUid: uid + 1,
      });
      try {
        // File permissions let this uid reach the socket; SO_PEERCRED is the
        // layer that actually refuses it, so probe never gets a result.
        expect(await refused.client.probe()).toBeNull();
      } finally {
        await refused.stop();
      }
    },
    TEST_TIMEOUT,
  );

  rootTest(
    "stop() kills the root daemon through the socket-scoped pkill (F90)",
    async () => {
      const scratch = await RootExecd.start({
        grantKeysJson: keys.grantKeysJson,
        exclaveId: built.exclaveId,
        allowedUid: uid,
      });
      const marker = socketMarkerPattern(scratch.socketPath);
      const daemonPids = () =>
        Bun.spawnSync(["sudo", "-n", "pgrep", "-f", marker], {
          stdout: "pipe",
          stderr: "ignore",
        })
          .stdout.toString()
          .trim();
      try {
        // Positive control: the root daemon's cmdline is visible from this
        // unprivileged process — without it the "gone" assertion below would
        // be vacuous on a host that hides other users' processes.
        expect(daemonPids()).not.toBe("");
        expect(await scratch.client.probe()).not.toBeNull();
      } finally {
        await scratch.stop();
      }
      // F90: the daemon ran as root via sudo, where a bare proc.kill from
      // this uid can EPERM and hang; termination must come from the
      // socket-scoped `sudo -n pkill`. Assert the process is really gone,
      // not merely that stop() returned.
      await waitFor(() => daemonPids() === "", 5_000);
      expect(await scratch.client.probe()).toBeNull();
    },
    TEST_TIMEOUT,
  );

  rootTest(
    "opens the approve policy (PR 2) and still rejects lease",
    async () => {
      // 0.10.0 PR 2: `approve` routes sudo requests through the unified
      // operations approval queue; `lease` stays policy_not_supported.
      const approve = await server.api(`/api/exclaves/${built.exclaveId}/sudo`, {
        method: "PATCH",
        body: JSON.stringify({ policy: "approve" }),
      });
      expect(approve.status).toBe(200);
      const opened = await server.exclave(built.exclaveId);
      expect(opened.sudo?.policy).toBe("approve");

      const lease = await server.api(`/api/exclaves/${built.exclaveId}/sudo`, {
        method: "PATCH",
        body: JSON.stringify({ policy: "lease" }),
      });
      expect(lease.status).toBe(422);

      // Restore the auto-approve policy for the remaining cases.
      const restore = await server.api(`/api/exclaves/${built.exclaveId}/sudo`, {
        method: "PATCH",
        body: JSON.stringify({ policy: "always" }),
      });
      expect(restore.status).toBe(200);
    },
    TEST_TIMEOUT,
  );

  rootTest(
    "a running sudo_exec does not block ping/secrets; revoke kills it",
    async () => {
      const started = Date.now();
      const running = client.callToolConcurrent("sudo_exec", {
        command: "sleep",
        args: ["30"],
        reason: "e2e revoke",
        timeoutMs: 20_000,
      });
      await Bun.sleep(300);

      // The MCP loop stays free while the privileged command runs.
      const secretStart = Date.now();
      const text = await client.callToolConcurrent("get_plain_secret", { key: "e2e_plain" });
      await client.pingConcurrent();
      expect(text).toBe("root-suite-plain");
      expect(Date.now() - secretStart).toBeLessThan(2_000);

      const revoke = await server.api(`/api/exclaves/${built.exclaveId}/sudo/revoke`, {
        method: "POST",
        body: JSON.stringify({ killInFlight: true }),
      });
      expect(revoke.status).toBe(200);

      const result = JSON.parse(await running) as {
        signal: string | null;
        exitCode: number | null;
      };
      expect(result.signal !== null || result.exitCode !== 0).toBe(true);
      expect(Date.now() - started).toBeLessThan(15_000);

      const record = await server.exclave(built.exclaveId);
      expect(record.sudo?.enabled).toBe(false);
    },
    TEST_TIMEOUT,
  );

  // F89: every rootTest above has registered — the counters are final here.
  // Bun defers describe callbacks until after module evaluation, so this log
  // cannot live at module level (it would always read 0). A rootless run must
  // not look like a suite that never loaded, and a privileged run must show
  // how many root cases it executes.
  if (rootReady()) {
    console.error(
      `[muzzle-e2e] sudo root suite: running ${registeredRootCases} root case(s) ` +
        "(passwordless sudo + systemd scope available)",
    );
  } else {
    console.error(
      `[muzzle-e2e] sudo root suite: skipping ${skippedRootCases} root case(s) ` +
        "(no passwordless sudo or no systemd scope); " +
        "set MUZZLE_E2E_REQUIRE_ROOT=1 to fail instead",
    );
  }
});

// F89: make the root-suite skip loud. A developer run stays green; the
// release gate (MUZZLE_E2E_REQUIRE_ROOT=1) fails instead of silently
// passing 0 of N cases. Module level: the skip decision is final there.
if (!rootReady() && process.env.MUZZLE_E2E_REQUIRE_ROOT === "1") {
  throw new Error(
    "[muzzle-e2e] MUZZLE_E2E_REQUIRE_ROOT=1 but the sudo root suite is " +
      "unavailable (needs Linux + passwordless `sudo -n` + a systemd scope)",
  );
}
