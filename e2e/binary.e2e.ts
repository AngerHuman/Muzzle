import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { FIELD_MARKERS } from "@muzzle/protocol";
import { McpProcess } from "./helpers/mcp";
import { type BuiltExclave, E2eServer } from "./helpers/server";

/**
 * E2E variant A: the compiled exclave artifact (a separate process, credentials
 * baked at build time) against the real server (a separate process, real SQLite,
 * TCP channel and build endpoint). Budget: 30 s wall, 15 s per test, 60 s setup.
 *
 * Run with `bun run test:e2e`. `KEEP=1` keeps the temp dir (it contains a live
 * token) and prints its path for diagnostics; never upload it.
 */

const TEST_TIMEOUT = 15_000;
const SETUP_TIMEOUT = 60_000;

/**
 * The version the Hub embeds into every artifact it builds (`version.txt` is the
 * product's single source of truth). Read from the file, never hardcoded, so a
 * release bump cannot leave this suite asserting the previous version.
 */
const PRODUCT_VERSION = readFileSync(new URL("../version.txt", import.meta.url), "utf8").trim();

const values = {
  plain: `plain-${crypto.randomUUID()}`,
  inject: `inject-${crypto.randomUUID()}`,
  gated: `gated-${crypto.randomUUID()}`,
  deniedInject: `denied-${crypto.randomUUID()}`,
  loginUser: `user-${crypto.randomUUID()}@example.com`,
  loginPassword: `pw-${crypto.randomUUID()}`,
};

const children = new Set<McpProcess>();
let server: E2eServer;
let primary: McpProcess;
let primaryExclave: BuiltExclave;

function spawn(binaryPath: string): McpProcess {
  // 0.10.10: a spawned binary enrolls on first run and WRITES its identity
  // into its runtime dir — keep that inside the e2e temp dir, never the real
  // $HOME. (runtimePaths appends the exclave id under MUZZLE_RUNTIME_DIR.)
  const child = new McpProcess(binaryPath, {
    MUZZLE_RUNTIME_DIR: join(server.dir, "runtime"),
  });
  children.add(child);
  return child;
}

process.on("exit", () => {
  for (const child of children) child.killNow();
});

beforeAll(async () => {
  server = await E2eServer.start();

  await server.createSecret({
    key: "e2e_plain",
    value: values.plain,
    modes: { plain: true, inject: false, browser: false },
  });
  await server.createSecret({
    key: "e2e_inject",
    value: values.inject,
    modes: { plain: false, inject: true, browser: false },
    // 0.10.8 T22: an empty allowedBins is deny-all now, so the fixture names
    // the one bin its test injects through.
    allowedBins: ["sh"],
  });
  await server.createSecret({
    key: "e2e_gated",
    value: values.gated,
    modes: { plain: false, inject: true, browser: false },
    allowedBins: ["sh"],
  });
  await server.createSecret({
    key: "e2e_denied_inject",
    value: values.deniedInject,
    modes: { plain: true, inject: false, browser: false },
  });
  await server.createSecret({
    key: "e2e_login",
    type: "login",
    data: {
      username: values.loginUser,
      password: values.loginPassword,
      uris: [{ uri: "https://example.com/login", match: "startsWith" }],
    },
    modes: { plain: true, inject: true, browser: false },
    allowedBins: ["sh"],
  });

  primaryExclave = await server.buildExclave("primary");
  primary = spawn(primaryExclave.binaryPath);
  await primary.initialize();
  await server.waitForConnected(primaryExclave.exclaveId);
}, SETUP_TIMEOUT);

afterAll(async () => {
  for (const child of [...children]) {
    await child.stop().catch(() => {});
  }
  await server?.dispose();
}, SETUP_TIMEOUT);

describe("compiled binary against a separate server process", () => {
  test(
    "0. --version prints the embedded product version and exits 0 before any handshake",
    async () => {
      // A bare environment: the version must come from the build, not from a
      // readable config, a live session or an mTLS certificate.
      const result = Bun.spawnSync([primaryExclave.binaryPath, "--version"], {
        env: { PATH: process.env.PATH ?? "" },
        stdout: "pipe",
        stderr: "pipe",
      });

      expect(result.exitCode).toBe(0);
      expect(result.stdout.toString().trim()).toBe(PRODUCT_VERSION);
      // The version is the whole answer: nothing else on stdout, no log noise.
      expect(result.stderr.toString()).toBe("");
    },
    TEST_TIMEOUT,
  );

  test(
    "0b. --self-check answers one JSON line: its version and its own sha256, exit 0",
    async () => {
      // The updater asks this of a binary it downloaded but has not run: the
      // digest is part of the answer so a swapped file is caught by the binary
      // itself, not only by the parent (docs/design/self-update.md §5).
      const result = Bun.spawnSync([primaryExclave.binaryPath, "--self-check"], {
        env: { PATH: process.env.PATH ?? "" },
        stdout: "pipe",
        stderr: "pipe",
      });

      expect(result.exitCode).toBe(0);
      expect(result.stderr.toString()).toBe("");
      const lines = result.stdout.toString().trim().split("\n");
      expect(lines).toHaveLength(1);
      expect(JSON.parse(lines[0] ?? "")).toEqual({
        ok: true,
        version: PRODUCT_VERSION,
        sha256: createHash("sha256").update(readFileSync(primaryExclave.binaryPath)).digest("hex"),
      });
    },
    TEST_TIMEOUT,
  );

  test(
    "0c. process.execve keeps the pid, the pipes and the environment (activation's assumption)",
    async () => {
      // Activation replaces the running image in place: same pid, same stdin
      // and stdout, a fresh environment. If Bun ever stops honouring that, the
      // agent would see EOF mid-session instead of a continuing MCP server, so
      // the platform contract is pinned here rather than assumed.
      const after = [
        'let data = "";',
        "for await (const chunk of Bun.stdin.stream()) data += new TextDecoder().decode(chunk);",
        "console.log(JSON.stringify({ pid: process.pid, phase: process.env.MUZZLE_EXEC_PHASE, stdin: data.trim() }));",
      ].join("\n");
      const before = [
        'process.stdout.write(JSON.stringify({ pid: process.pid, phase: "before" }) + "\\n");',
        `process.execve(process.execPath, [process.execPath, "-e", ${JSON.stringify(after)}], { ...process.env, MUZZLE_EXEC_PHASE: "after" });`,
      ].join("\n");

      const proc = Bun.spawn([process.execPath, "-e", before], {
        stdin: "pipe",
        stdout: "pipe",
        stderr: "pipe",
      });
      proc.stdin.write("ping\n");
      await proc.stdin.end();
      const stdout = await new Response(proc.stdout).text();
      const exitCode = await proc.exited;

      expect(exitCode).toBe(0);
      const reported = stdout
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { pid: number; phase: string; stdin?: string });
      expect(reported).toHaveLength(2);
      // Same pid: the image was replaced, not a child forked.
      expect(reported[1]?.pid).toBe(reported[0]?.pid);
      expect(reported[0]?.phase).toBe("before");
      expect(reported[1]?.phase).toBe("after");
      // The pipe carried across the exec: this is what the agent's stdio is.
      expect(reported[1]?.stdin).toBe("ping");
    },
    TEST_TIMEOUT,
  );

  test(
    "1. baked token + handshake expose exactly the expected tools, no rest_request",
    async () => {
      expect(primary.alive()).toBe(true);

      // The binary receives PATH/HOME plus the benign MUZZLE_RUNTIME_DIR the
      // spawn helper sets (0.10.10: the enrolled identity must not land in
      // the real $HOME); every secret — token, URL, embedded build var — is
      // baked in, never passed at runtime.
      if (process.platform === "linux") {
        const environ = await Bun.file(`/proc/${primary.pid()}/environ`).text();
        for (const forbidden of ["TOKEN=", "BASE_URL=", "MUZZLE_EMBED_", "MUZZLE_ENROLL"]) {
          expect(environ).not.toContain(forbidden);
        }
        expect(environ).toContain("MUZZLE_RUNTIME_DIR=");
      }

      const tools = await primary.toolsList();
      const expectedTools = [
        "get_plain_secret",
        "inject_secret",
        "list_secrets",
        "browser_open",
        "browser_navigate",
        "browser_snapshot",
        "browser_act",
        "browser_fill_secret",
        "browser_screenshot",
        "browser_downloads",
        "browser_download_save",
        "browser_close",
        "browser_profiles_list",
        "browser_profile_delete",
        "browser_reload",
        "browser_request_takeover",
        // 0.10.0 PR 1: the unified-operations tools, statically listed like
        // the secrets tools (a Hub without operations.* rejects the calls).
        "wait_for_operation",
        "cancel_operation",
        // Phase 3 registers sudo_exec only on Linux (the executor socket is Linux-only).
        ...(process.platform === "linux" ? ["sudo_exec"] : []),
      ].sort();
      expect(tools.map((tool) => tool.name).sort()).toEqual(expectedTools);
      expect(tools.some((tool) => tool.name === "rest_request")).toBe(false);
    },
    TEST_TIMEOUT,
  );

  test(
    "2. list_secrets exposes key, type and field presence markers; get enforces plain",
    async () => {
      const text = await primary.callTool("list_secrets");
      const envelope = JSON.parse(text) as {
        secrets: Array<{
          key: string;
          type: string;
          modes: unknown;
          fields: Record<string, string>;
          uris?: { uri: string; match: string }[];
        }>;
        total: number;
        truncated: boolean;
      };
      const entries = envelope.secrets;

      expect(entries.map((entry) => entry.key)).toEqual(
        expect.arrayContaining([
          "e2e_plain",
          "e2e_inject",
          "e2e_gated",
          "e2e_denied_inject",
          "e2e_login",
        ]),
      );
      const allowedKeys = ["fields", "freshness", "key", "modes", "origin", "type", "uris"];
      const markers = new Set(FIELD_MARKERS);
      for (const entry of entries) {
        for (const key of Object.keys(entry)) expect(allowedKeys).toContain(key);
        expect(Object.keys(entry)).toEqual(
          expect.arrayContaining(["fields", "key", "modes", "type"]),
        );
        for (const marker of Object.values(entry.fields)) {
          expect(markers.has(marker), `non-marker field value: ${marker}`).toBe(true);
        }
      }
      const login = entries.find((entry) => entry.key === "e2e_login");
      expect(login?.type).toBe("login");
      expect(login?.fields).toEqual({
        username: "<REDACTED>",
        password: "<REDACTED>",
        totp: "EMPTY",
      });
      expect(login?.uris).toEqual([{ uri: "https://example.com/login", match: "startsWith" }]);
      expect(text).not.toContain("maskedValue");
      for (const value of Object.values(values)) expect(text).not.toContain(value);

      expect(await primary.callTool("get_plain_secret", { key: "e2e_plain" })).toBe(values.plain);
      await expect(primary.callTool("get_plain_secret", { key: "e2e_inject" })).rejects.toThrow(
        "mode_forbidden",
      );

      // Paging works end-to-end through the compiled binary, and the envelope
      // carries the paging state the agent needs to keep going.
      expect(envelope.total).toBeGreaterThanOrEqual(entries.length);
      expect(envelope.truncated).toBe(false);
      const paged = JSON.parse(
        (await primary.callTool("list_secrets", { limit: 2 })) as string,
      ) as { secrets: unknown[]; truncated: boolean };
      expect(paged.secrets).toHaveLength(2);
      expect(paged.truncated).toBe(true);
    },
    TEST_TIMEOUT,
  );

  test(
    "2b. typed secrets: multi-field types require `field`, text reveals by default",
    async () => {
      // Multi-field types have no implicit field: the caller names one.
      await expect(primary.callTool("get_plain_secret", { key: "e2e_login" })).rejects.toThrow(
        "bad_request",
      );
      expect(
        await primary.callTool("get_plain_secret", { key: "e2e_login", field: "username" }),
      ).toBe(values.loginUser);
      expect(
        await primary.callTool("get_plain_secret", { key: "e2e_login", field: "password" }),
      ).toBe(values.loginPassword);
      await expect(
        primary.callTool("get_plain_secret", { key: "e2e_login", field: "totp" }),
      ).rejects.toThrow("bad_request");

      // inject_secret takes the same `env` map: USER gets the (non-sensitive)
      // username, PASS the password, and only the password is redacted.
      const raw = await primary.callTool("inject_secret", {
        key: "e2e_login",
        env: { SITE_USER: "username", SITE_PASS: "password" },
        command: "sh",
        args: ["-c", 'printf "%s|%s\\n" "$SITE_USER" "$SITE_PASS"'],
      });
      const result = JSON.parse(raw) as { exitCode: number; stdout: string; stderr: string };
      expect(result.exitCode).toBe(0);
      expect(result.stdout.trim()).toBe(`${values.loginUser}|[REDACTED]`);
      expect(result.stdout).not.toContain(values.loginPassword);
      expect(result.stderr).not.toContain(values.loginPassword);

      // The legacy single-variable form is gone: the tool requires `env`.
      await expect(
        primary.callTool("inject_secret", { key: "e2e_login", command: "sh" }),
      ).rejects.toThrow(/env is required/);
    },
    TEST_TIMEOUT,
  );

  test(
    "3. inject_secret redacts output and scrubs the gateway environment",
    async () => {
      const raw = await primary.callTool("inject_secret", {
        key: "e2e_inject",
        env: { E2E_SECRET: "value" },
        command: "sh",
        args: ["-c", 'printf "%s\\n" "$E2E_SECRET"; env'],
      });
      const result = JSON.parse(raw) as { exitCode: number; stdout: string; stderr: string };

      expect(result.exitCode).toBe(0);
      expect(result.stdout).toContain("[REDACTED]");
      expect(result.stdout).toContain("E2E_SECRET=[REDACTED]");
      expect(result.stdout).not.toContain(values.inject);
      expect(result.stderr).not.toContain(values.inject);

      for (const forbidden of ["TOKEN=", "BASE_URL=", "MUZZLE_"]) {
        expect(result.stdout).not.toContain(forbidden);
        expect(result.stderr).not.toContain(forbidden);
      }
    },
    TEST_TIMEOUT,
  );

  test(
    "4. policy denials and oversize leave the session usable",
    async () => {
      await expect(
        primary.callTool("inject_secret", {
          key: "e2e_denied_inject",
          env: { X: "value" },
          command: "sh",
        }),
      ).rejects.toThrow("mode_forbidden");

      await expect(
        primary.callTool("inject_secret", {
          key: "e2e_gated",
          env: { X: "value" },
          command: "/bin/sh",
        }),
      ).rejects.toThrow("bin_not_allowed");

      await expect(
        primary.callTool("inject_secret", {
          key: "e2e_inject",
          env: { X: "value" },
          command: "sh",
          args: Array.from({ length: 129 }, () => "a"),
        }),
      ).rejects.toThrow("bad_request");

      await expect(
        primary.callTool("inject_secret", {
          key: "e2e_inject",
          env: { X: "value" },
          command: "sh",
          args: ["a".repeat(140_000)],
        }),
      ).rejects.toThrow("cap is 131072");

      expect(await primary.callTool("get_plain_secret", { key: "e2e_plain" })).toBe(values.plain);
    },
    TEST_TIMEOUT,
  );

  test(
    "5. revoke: live session ends, a revoked copy is terminal without retries",
    async () => {
      await server.revoke(primaryExclave.exclaveId);
      await primary.waitForStderr("exclave rejected: client certificate invalid or revoked");

      // The session is terminal: the next call fails immediately instead of
      // waiting for the 10 s op deadline.
      const started = Date.now();
      await expect(primary.callTool("list_secrets")).rejects.toThrow(/exclave session down/);
      expect(Date.now() - started).toBeLessThan(2_000);
      expect(primary.alive()).toBe(true);

      const record = await server.exclave(primaryExclave.exclaveId);
      expect(record.status).toBe("revoked");
      const sessionsResponse = await server.api(
        `/api/exclaves/${primaryExclave.exclaveId}/sessions`,
      );
      const sessions = (await sessionsResponse.json()) as Array<{ closeReason: string | null }>;
      expect(sessions.some((session) => session.closeReason === "revoked")).toBe(true);

      // A fresh process with the revoked token: one terminal line, no retries,
      // and the process stays alive (stdio is independent of the WS session).
      const revoked = spawn(primaryExclave.binaryPath);
      await revoked.initialize();
      await revoked.waitForStderr("exclave rejected: client certificate invalid or revoked");
      await expect(revoked.callTool("list_secrets")).rejects.toThrow(/exclave session down/);

      await Bun.sleep(700);
      expect(
        revoked.stderrLineCount("exclave rejected: client certificate invalid or revoked"),
      ).toBe(1);
      expect(revoked.alive()).toBe(true);
      await revoked.stop();
    },
    TEST_TIMEOUT,
  );

  test(
    "6. duplicate copy gets 4409 and paces from the close-reason stale window",
    async () => {
      const exclave = await server.buildExclave("duplicate");
      const first = spawn(exclave.binaryPath);
      await first.initialize();
      await server.waitForConnected(exclave.exclaveId);

      const second = spawn(exclave.binaryPath);
      await second.initialize();
      await second.waitForStderr("(4409)");

      const line = second
        .stderr()
        .split("\n")
        .find((entry) => entry.includes("(4409)"));
      const delay = /reconnecting in (\d+)ms/.exec(line ?? "");
      expect(delay).not.toBeNull();
      // 60 s default stale window + 500..750 ms jitter, learned from the close
      // reason before any welcome. The suite must never wait for 3 strikes.
      const delayMs = Number(delay?.[1]);
      expect(delayMs).toBeGreaterThanOrEqual(60_500);
      expect(delayMs).toBeLessThanOrEqual(60_750);

      const record = await server.exclave(exclave.exclaveId);
      expect(record.conflictCount).toBe(1);
      expect(record.connected).toBe(true);

      // The first copy still answers; the second is alive but parked in backoff.
      expect(JSON.parse(await first.callTool("list_secrets"))).toBeInstanceOf(Object);
      expect(second.alive()).toBe(true);
      expect(second.stderrLineCount("(4409)")).toBe(1);

      await second.stop();
      await first.stop();
    },
    TEST_TIMEOUT,
  );

  test(
    "7. SIGTERM: client reconnects with backoff after a same-port restart",
    async () => {
      const exclave = await server.buildExclave("restart");
      const client = spawn(exclave.binaryPath);
      await client.initialize();
      await server.waitForConnected(exclave.exclaveId);

      expect(JSON.parse(await client.callTool("list_secrets"))).toBeInstanceOf(Object);

      await server.stopProcess();
      await client.waitForStderr("closed (1000)");

      await server.restart();
      await server.waitForConnected(exclave.exclaveId, 10_000);

      expect(JSON.parse(await client.callTool("list_secrets"))).toBeInstanceOf(Object);
      await client.stop();
    },
    TEST_TIMEOUT,
  );

  test(
    "8. protocol 2026-07-28: discover → tools without initialize, results carry resultType + cache fields",
    async () => {
      const exclave = await server.buildExclave("modern");
      const client = spawn(exclave.binaryPath);

      // No initialize / notifications/initialized: the stateless modern
      // handshake is server/discover alone.
      const discovered = await client.discover();
      expect(discovered.capabilities).toEqual({ tools: {} });
      expect(discovered._meta).toEqual({
        "io.modelcontextprotocol/serverInfo": { name: "muzzle", version: PRODUCT_VERSION },
      });

      const tools = await client.toolsList(true);
      const expectedTools = [
        "get_plain_secret",
        "inject_secret",
        "list_secrets",
        "browser_open",
        "browser_navigate",
        "browser_snapshot",
        "browser_act",
        "browser_fill_secret",
        "browser_screenshot",
        "browser_downloads",
        "browser_download_save",
        "browser_close",
        "browser_profiles_list",
        "browser_profile_delete",
        "browser_reload",
        "browser_request_takeover",
        // 0.10.0 PR 1: the unified-operations tools, statically listed like
        // the secrets tools (a Hub without operations.* rejects the calls).
        "wait_for_operation",
        "cancel_operation",
        // Phase 3 registers sudo_exec only on Linux (the executor socket is Linux-only).
        ...(process.platform === "linux" ? ["sudo_exec"] : []),
      ].sort();
      expect(tools.map((tool) => tool.name).sort()).toEqual(expectedTools);

      await server.waitForConnected(exclave.exclaveId);
      const text = await client.callTool("get_plain_secret", { key: "e2e_plain" }, true);
      expect(text).toBe(values.plain);
      await client.ping(true);

      expect(client.alive()).toBe(true);
      await client.stop();
    },
    TEST_TIMEOUT,
  );
});
