import { Database } from "bun:sqlite";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { join } from "node:path";
import type { SudoSigningKeysResponse } from "@muzzle/protocol/admin";
import { ExecdError } from "../clients/basic/src/execd/client";
import { RootExecd, readServerSigningKey, rootAvailable, signTestGrant } from "./helpers/execd";
import { McpProcess } from "./helpers/mcp";
import { type BuiltExclave, E2eServer } from "./helpers/server";

/**
 * Phase 5 sudo E2E.
 *
 * - A1 always runs: a compiled client with no `muzzle-execd` must degrade to
 *   `sudo_disabled`/`executor.available=false` while secrets keep working.
 *   Its Linux-only assertions (the os attestation, the `sudo_exec` tool) are
 *   guarded by `process.platform` — the tool does not exist elsewhere (F88).
 * - The real-root suite runs only where `sudo -n true` works. It starts the
 *   *compiled* `muzzle-execd` as root with real `0644 root:root` config, so
 *   `SO_PEERCRED`, the `0750`/`0660` socket, grant verification and the
 *   `sudo_exec` pipeline are exercised end to end.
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

function spawnClient(binaryPath: string, socketPath?: string): McpProcess {
  const child = new McpProcess(
    binaryPath,
    socketPath === undefined ? {} : { MUZZLE_EXECD_SOCKET: socketPath },
  );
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

/** A fresh, correctly signed `uname -a` grant for direct-UDS tests. */
async function unameGrant(
  execd: RootExecd,
  server: E2eServer,
  keys: SudoSigningKeysResponse,
  exclaveId: string,
  overrides: { jti?: string; binarySha256?: string } = {},
) {
  const plan = await execd.client.prepare({
    command: "uname",
    args: ["-a"],
    cwd: "/",
    profile: "uname",
  });
  const privateKey = await readServerSigningKey(server.dir);
  const now = Math.floor(Date.now() / 1000);
  return signTestGrant({
    privateKeyPem: privateKey,
    kid: keys.active.kid,
    alg: keys.active.alg,
    payload: {
      jti: overrides.jti ?? crypto.randomUUID(),
      requestId: `sr_e2e_${now}_${Math.random().toString(16).slice(2, 8)}`,
      exclaveId,
      hostId: plan.hostId,
      callerUid: uid,
      profile: plan.profile,
      execPath: plan.execPath,
      binarySha256: overrides.binarySha256 ?? plan.binarySha256,
      argv: plan.argv,
      cwd: plan.cwd,
      runAsUid: 0,
      runAsGid: 0,
      timeoutMs: 10_000,
      maxOutputBytes: 65_536,
      iat: now,
      exp: now + 30,
    },
  });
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
      modes: { plain: true, inject: false, rest: false },
    });
    built = await server.buildExclave("noexecd");
    client = spawnClient(built.binaryPath);
    await client.initialize();
    await server.waitForConnected(built.exclaveId);
  }, SETUP_TIMEOUT);

  afterAll(async () => {
    if (client) await stopClient(client);
    await server?.dispose();
  }, SETUP_TIMEOUT);

  test("posture reports no executor and sudo stays disabled", async () => {
    await waitFor(async () => {
      const record = await server.exclave(built.exclaveId);
      return record.sudo?.posture?.executor.available === false;
    });

    const record = await server.exclave(built.exclaveId);
    // F88: the os attestation and the `sudo_exec` tool are Linux-only — the
    // tool is absent from `tools/list` on every other platform.
    if (process.platform === "linux") {
      expect(record.sudo?.posture?.os).toBe("linux");
      const tools = await client.toolsList();
      expect(tools.map((tool) => tool.name)).toContain("sudo_exec");
    }
    expect(record.sudo?.posture?.executor.available).toBe(false);
    expect(record.sudo?.enabled).toBe(false);

    const enable = await server.api(`/api/exclaves/${built.exclaveId}/sudo`, {
      method: "PATCH",
      body: JSON.stringify({ enabled: true }),
    });
    expect(enable.status).toBe(409);
  });

  test("sudo_exec refuses locally; secrets keep working", async () => {
    // F88: `sudo_exec` only exists on Linux; elsewhere the call would fail
    // with "Tool sudo_exec not found" before the gate is ever consulted.
    if (process.platform === "linux") {
      await expect(
        client.callTool("sudo_exec", { command: "uname", args: ["-a"], reason: "e2e" }),
      ).rejects.toThrow(/sudo_disabled|execd_unavailable/);
    }

    const text = await client.callTool("get_plain_secret", { key: "e2e_plain" });
    expect(text).toBe("plain");
    await client.ping();
  });
});

const rootSuite = rootAvailable() ? describe : describe.skip;

rootSuite("B: real root muzzle-execd + real Hub", () => {
  let server: E2eServer;
  let built: BuiltExclave;
  let execd: RootExecd;
  let client: McpProcess;
  let keys: SudoSigningKeysResponse;

  beforeAll(async () => {
    server = await E2eServer.start();
    await server.createSecret({
      key: "e2e_plain",
      value: "root-suite-plain",
      modes: { plain: true, inject: false, rest: false },
    });
    built = await server.buildExclave("rootsudo");
    keys = await signingKeys(server);
    execd = await RootExecd.start({
      grantKeysJson: keys.grantKeysJson,
      exclaveId: built.exclaveId,
      allowedUid: uid,
    });

    client = spawnClient(built.binaryPath, execd.socketPath);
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
      body: JSON.stringify({ enabled: true, allowedBins: ["uname", "sleep"] }),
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

  afterAll(async () => {
    if (client) await stopClient(client);
    await execd?.stop();
    await server?.dispose();
  }, SETUP_TIMEOUT);

  test(
    "full auto-approve cycle, audit row scrubbed after report",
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
        let row:
          | {
              status: string;
              decision_actor: string | null;
              exit_code: number | null;
              grant_payload_b64: string | null;
              grant_sig_b64: string | null;
              reported_at: string | null;
              output_sha256: string | null;
            }
          | undefined;
        await waitFor(() => {
          row =
            (db
              .query(
                `SELECT status, decision_actor, exit_code, grant_payload_b64, grant_sig_b64,
                        reported_at, output_sha256
                   FROM sudo_requests WHERE exclave_id = ? ORDER BY created_at DESC LIMIT 1`,
              )
              .get(built.exclaveId) as typeof row) ?? undefined;
          return row?.reported_at != null;
        });
        expect(row?.status).toBe("approved");
        expect(row?.decision_actor).toBe("auto");
        expect(row?.exit_code).toBe(0);
        expect(row?.output_sha256).not.toBeNull();
        expect(row?.grant_payload_b64).toBeNull();
        expect(row?.grant_sig_b64).toBeNull();
      } finally {
        db.close();
      }
    },
    TEST_TIMEOUT,
  );

  test(
    "a Hub-signed grant is one-shot on the real UDS",
    async () => {
      const plan = await execd.client.prepare({
        command: "uname",
        args: ["-a"],
        cwd: "/",
        profile: "uname",
      });
      const privateKey = await readServerSigningKey(server.dir);
      const now = Math.floor(Date.now() / 1000);
      const grant = signTestGrant({
        privateKeyPem: privateKey,
        kid: keys.active.kid,
        alg: keys.active.alg,
        payload: {
          jti: crypto.randomUUID(),
          requestId: `sr_e2e_replay_${now}`,
          exclaveId: built.exclaveId,
          hostId: plan.hostId,
          callerUid: uid,
          profile: plan.profile,
          execPath: plan.execPath,
          binarySha256: plan.binarySha256,
          argv: plan.argv,
          cwd: plan.cwd,
          runAsUid: 0,
          runAsGid: 0,
          timeoutMs: 10_000,
          maxOutputBytes: 65_536,
          iat: now,
          exp: now + 30,
        },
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

  test(
    "local policy denies a command and a swapped binary is refused",
    async () => {
      let denied: unknown;
      try {
        await execd.client.prepare({ command: "cat", cwd: "/" });
      } catch (error) {
        denied = error;
      }
      expect(denied).toBeInstanceOf(ExecdError);
      expect((denied as ExecdError).code).toBe("policy_denied");

      const plan = await execd.client.prepare({
        command: "uname",
        args: ["-a"],
        cwd: "/",
        profile: "uname",
      });
      const privateKey = await readServerSigningKey(server.dir);
      const now = Math.floor(Date.now() / 1000);
      const grant = signTestGrant({
        privateKeyPem: privateKey,
        kid: keys.active.kid,
        alg: keys.active.alg,
        payload: {
          jti: crypto.randomUUID(),
          requestId: `sr_e2e_changed_${now}`,
          exclaveId: built.exclaveId,
          hostId: plan.hostId,
          callerUid: uid,
          profile: plan.profile,
          execPath: plan.execPath,
          // A hash the file cannot have: the executor must refuse before exec.
          binarySha256: "0".repeat(64),
          argv: plan.argv,
          cwd: plan.cwd,
          runAsUid: 0,
          runAsGid: 0,
          timeoutMs: 10_000,
          maxOutputBytes: 65_536,
          iat: now,
          exp: now + 30,
        },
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

  test(
    "a restart keeps the jti replay guard",
    async () => {
      const scratch = await RootExecd.start({
        grantKeysJson: keys.grantKeysJson,
        exclaveId: built.exclaveId,
        allowedUid: uid,
      });
      try {
        const grant = await unameGrant(scratch, server, keys, built.exclaveId);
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

  test(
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

  test(
    "v1 rejects approve/lease policy",
    async () => {
      for (const policy of ["approve", "lease"]) {
        const response = await server.api(`/api/exclaves/${built.exclaveId}/sudo`, {
          method: "PATCH",
          body: JSON.stringify({ policy }),
        });
        expect(response.status).toBe(422);
      }
    },
    TEST_TIMEOUT,
  );

  test(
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
});
