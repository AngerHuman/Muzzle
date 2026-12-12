#!/usr/bin/env bun
/**
 * Root smoke client for `muzzle-execd` (Phase 2 step 2.6). Runs as the
 * *unprivileged* agent uid against a socket served by root; signs its own
 * grants with a throwaway key, exactly like the Hub would.
 *
 * Assertions:
 *   1. probe returns the host policy hash and the connected uid;
 *   2. prepare resolves the binary and returns the profile/limits;
 *   3. exec runs the grant and returns stdout;
 *   4. replaying the same grant is `grant_replayed`;
 *   5. a command outside the policy is `policy_denied`;
 *   6. cancel from the same uid interrupts a long-running exec.
 *
 * Exits non-zero on the first failed assertion. It is driven by
 * `scripts/smoke-execd-root.sh` (or `bun run smoke:execd-client` with the
 * same arguments); not part of `bun test`.
 */

import { sign as cryptoSign, randomUUID } from "node:crypto";
import { readFileSync } from "node:fs";
import { connect, type Socket } from "node:net";
import {
  SUDO_GRANT_DOMAIN_PREFIX,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import { createExecdClient } from "../clients/basic/src/execd/client";

interface Args {
  socket: string;
  key: string;
  kid: string;
  uid: number;
  gid: number;
  hostId: string;
  exclaveId: string;
  profile: string;
  runAsUid: number;
  runAsGid: number;
}

function parseArgs(argv: string[]): Args {
  const map = new Map<string, string>();
  for (let i = 0; i < argv.length; i += 1) {
    const raw = argv[i];
    if (raw === undefined || !raw.startsWith("--")) throw new Error(`bad arg: ${raw}`);
    const [flag, inline] = raw.split("=", 2);
    if (flag === undefined) throw new Error(`bad arg: ${raw}`);
    const value = inline ?? argv[i + 1];
    if (value === undefined) throw new Error(`${flag} needs a value`);
    map.set(flag.slice(2), value);
    if (inline === undefined) i += 1;
  }
  const need = (name: string): string => {
    const value = map.get(name);
    if (value === undefined) throw new Error(`missing --${name}`);
    return value;
  };
  return {
    socket: need("socket"),
    key: need("key"),
    kid: need("kid"),
    uid: Number(need("uid")),
    gid: Number(need("gid")),
    hostId: need("host-id"),
    exclaveId: need("exclave-id"),
    profile: need("profile"),
    runAsUid: Number(need("run-as-uid")),
    runAsGid: Number(need("run-as-gid")),
  };
}

interface Frame {
  id: number;
  ok: boolean;
  result?: unknown;
  code?: string;
  message?: string;
}

function open(socketPath: string): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = connect(socketPath);
    socket.once("connect", () => resolve(socket));
    socket.once("error", reject);
  });
}

let nextId = 1;

function call(socket: Socket, op: string, params: Record<string, unknown>): Promise<Frame> {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    let buffer = "";
    const onData = (chunk: Buffer): void => {
      buffer += chunk.toString("utf8");
      const newline = buffer.indexOf("\n");
      if (newline === -1) return;
      socket.off("data", onData);
      const frame = JSON.parse(buffer.slice(0, newline)) as Frame;
      if (frame.id !== id) reject(new Error(`frame id ${frame.id} != ${id}`));
      else resolve(frame);
    };
    socket.on("data", onData);
    socket.once("error", reject);
    socket.write(`${JSON.stringify({ id, op, params })}\n`);
  });
}

function expect(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(`ASSERT: ${message}`);
}

function signGrant(
  args: Args,
  claim: Omit<SudoGrantPayload, "kid" | "alg" | "v">,
): SudoGrantEnvelope {
  const payload: SudoGrantPayload = { v: 1, kid: args.kid, alg: "ed25519", ...claim };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signature = cryptoSign(
    null,
    Buffer.concat([
      Buffer.from(SUDO_GRANT_DOMAIN_PREFIX, "utf8"),
      Buffer.from(payloadB64, "ascii"),
    ]),
    readFileSync(args.key, "utf8"),
  );
  return { payloadB64, sigB64: signature.toString("base64url") };
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));
  const socket = await open(args.socket);
  socket.on("error", () => {});

  // 1. probe
  const probe = await call(socket, "probe", {});
  expect(probe.ok, `probe failed: ${probe.code} ${probe.message}`);
  const posture = probe.result as {
    available: boolean;
    policyHash: string | null;
    callerUid: number;
    hostId: string;
  };
  expect(posture.available, "probe.available");
  expect(typeof posture.policyHash === "string", "probe.policyHash");
  expect(posture.callerUid === args.uid, `probe.callerUid ${posture.callerUid} != ${args.uid}`);
  console.log(
    `ok probe: host=${posture.hostId} uid=${posture.callerUid} policy=${posture.policyHash}`,
  );

  // 2. prepare
  const prepared = await call(socket, "prepare", {
    command: "uname",
    args: ["-a"],
    cwd: "/",
    profile: args.profile,
  });
  expect(prepared.ok, `prepare failed: ${prepared.code} ${prepared.message}`);
  const plan = prepared.result as {
    execPath: string;
    binarySha256: string;
    argv: string[];
    cwd: string;
    maxTimeoutMs: number;
    maxOutputBytes: number;
    callerUid: number;
  };
  expect(plan.callerUid === args.uid, "prepare.callerUid");
  console.log(`ok prepare: ${plan.execPath} sha=${plan.binarySha256.slice(0, 12)}…`);

  // 3. exec
  const now = Math.floor(Date.now() / 1000);
  const grant = signGrant(args, {
    jti: randomUUID(),
    requestId: `sr_smoke_${now}`,
    exclaveId: args.exclaveId,
    hostId: args.hostId,
    callerUid: args.uid,
    profile: args.profile,
    execPath: plan.execPath,
    binarySha256: plan.binarySha256,
    argv: plan.argv,
    cwd: plan.cwd,
    runAsUid: args.runAsUid,
    runAsGid: args.runAsGid,
    timeoutMs: Math.min(10_000, plan.maxTimeoutMs),
    maxOutputBytes: Math.min(65_536, plan.maxOutputBytes),
    iat: now,
    exp: now + 30,
  });
  const executed = await call(socket, "exec", { grant });
  expect(executed.ok, `exec failed: ${executed.code} ${executed.message}`);
  const result = executed.result as { stdout: string; exitCode: number | null; jti: string };
  expect(result.stdout.includes("Linux"), `stdout=${JSON.stringify(result.stdout)}`);
  expect(result.exitCode === 0, `exitCode=${result.exitCode}`);
  console.log(`ok exec: exit=${result.exitCode} stdout=${JSON.stringify(result.stdout.trim())}`);

  // 4. replay
  const replayed = await call(socket, "exec", { grant });
  expect(!replayed.ok && replayed.code === "grant_replayed", `replay: ${replayed.code}`);
  console.log("ok replay rejected: grant_replayed");

  // 5. policy denial
  const denied = await call(socket, "prepare", {
    command: "id",
    cwd: "/",
  });
  expect(!denied.ok && denied.code === "policy_denied", `denial: ${denied.code}`);
  console.log("ok policy denial: policy_denied");

  // 6. cancel: start a long exec on its own connection, then cancel by jti.
  const longPlan = await call(socket, "prepare", {
    command: "sleep",
    args: ["30"],
    cwd: "/",
    profile: "sleep",
  });
  expect(longPlan.ok, `sleep prepare failed: ${longPlan.code} ${longPlan.message}`);
  const long = longPlan.result as typeof plan;
  const sleepGrant = signGrant(args, {
    jti: randomUUID(),
    requestId: `sr_smoke_sleep_${now}`,
    exclaveId: args.exclaveId,
    hostId: args.hostId,
    callerUid: args.uid,
    profile: "sleep",
    execPath: long.execPath,
    binarySha256: long.binarySha256,
    argv: long.argv,
    cwd: long.cwd,
    runAsUid: args.runAsUid,
    runAsGid: args.runAsGid,
    timeoutMs: 10_000,
    maxOutputBytes: 4_096,
    iat: now,
    exp: now + 30,
  });
  const jti = (
    JSON.parse(Buffer.from(sleepGrant.payloadB64, "base64url").toString("utf8")) as {
      jti: string;
    }
  ).jti;

  const execSocket = await open(args.socket);
  execSocket.on("error", () => {});
  const running = call(execSocket, "exec", { grant: sleepGrant });
  await Bun.sleep(300);
  const cancelSocket = await open(args.socket);
  cancelSocket.on("error", () => {});
  const cancelled = await call(cancelSocket, "cancel", { jti });
  expect(
    cancelled.ok && (cancelled.result as { cancelled: boolean }).cancelled === true,
    `cancel: ${JSON.stringify(cancelled)}`,
  );
  const started = Date.now();
  const finished = await running;
  expect(finished.ok, `cancelled exec failed: ${finished.code} ${finished.message}`);
  const finishedResult = finished.result as { signal: string | null; exitCode: number | null };
  // PGID path reports the signal (SIGTERM); the systemd scope path reports
  // systemd-run's non-zero wrapper exit instead. Either proves the kill landed.
  expect(
    finishedResult.signal !== null || finishedResult.exitCode !== 0,
    `cancelled exec should be terminated: ${JSON.stringify(finishedResult)}`,
  );
  expect(Date.now() - started < 5_000, "cancelled exec did not stop promptly");
  console.log(`ok cancel: signal=${finishedResult.signal} in ${Date.now() - started}ms`);

  // 7. timeout: a 1s grant deadline kills a 30s payload promptly.
  const timeoutGrant = signGrant(args, {
    jti: randomUUID(),
    requestId: `sr_smoke_timeout_${now}`,
    exclaveId: args.exclaveId,
    hostId: args.hostId,
    callerUid: args.uid,
    profile: "sleep",
    execPath: long.execPath,
    binarySha256: long.binarySha256,
    argv: long.argv,
    cwd: long.cwd,
    runAsUid: args.runAsUid,
    runAsGid: args.runAsGid,
    timeoutMs: 1_000,
    maxOutputBytes: 4_096,
    iat: now,
    exp: now + 30,
  });
  const timeoutStarted = Date.now();
  const timedOut = await call(socket, "exec", { grant: timeoutGrant });
  expect(timedOut.ok, `timeout exec failed: ${timedOut.code} ${timedOut.message}`);
  const timeoutResult = timedOut.result as { signal: string | null; exitCode: number | null };
  expect(
    timeoutResult.signal !== null || timeoutResult.exitCode !== 0,
    `timeout should terminate: ${JSON.stringify(timeoutResult)}`,
  );
  expect(Date.now() - timeoutStarted < 5_000, "timeout did not stop promptly");
  console.log(`ok timeout: ${Date.now() - timeoutStarted}ms`);

  socket.destroy();
  execSocket.destroy();
  cancelSocket.destroy();

  // Phase 3 wire compatibility: the shipped clients/basic client against the
  // real root executor (not a fake server).
  const execd = createExecdClient({ socketPath: args.socket });
  const probed = await execd.probe();
  expect(probed !== null, "ExecdClient.probe returned null");
  expect(probed?.hostId === args.hostId, `probe host ${probed?.hostId}`);
  const planned = await execd.prepare({
    command: "uname",
    args: ["-a"],
    cwd: "/",
    profile: args.profile,
  });
  const clientNow = Math.floor(Date.now() / 1000);
  const clientGrant = signGrant(args, {
    jti: randomUUID(),
    requestId: `sr_smoke_client_${clientNow}`,
    exclaveId: args.exclaveId,
    hostId: args.hostId,
    callerUid: args.uid,
    profile: args.profile,
    execPath: planned.execPath,
    binarySha256: planned.binarySha256,
    argv: planned.argv,
    cwd: planned.cwd,
    runAsUid: args.runAsUid,
    runAsGid: args.runAsGid,
    timeoutMs: Math.min(10_000, planned.maxTimeoutMs),
    maxOutputBytes: Math.min(65_536, planned.maxOutputBytes),
    iat: clientNow,
    exp: clientNow + 30,
  });
  const clientResult = await execd.exec(clientGrant, 10_000);
  expect(clientResult.stdout.includes("Linux"), "ExecdClient exec stdout");
  console.log(`ok clients/basic execd client: ${planned.execPath}`);

  console.log("SMOKE PASS");
}

await main();
