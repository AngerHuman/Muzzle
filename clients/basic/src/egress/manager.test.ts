/**
 * Unit tests for the exclave EgressManager (clients/basic/src/egress/manager.ts).
 *
 * Runs the REAL manager (real TLS dial + real SPKI pin verification) against
 * a fake navigator ingress: a TLS server on loopback that speaks the HTTP
 * wire — it raw-parses the phase-1 `POST /egress/ready` upgrade, answers
 * 101 Switching Protocols (parking the socket) or an error status with
 * X-Muzzle-Error, then claims parked sockets with a raw HTTP CONNECT and
 * reads the manager's 200/error answer. A loopback echo server plays the
 * target. Covers pool fill, waitReady, pin mismatch, phase-1 error
 * fatality (401/410) vs 429 pool_full nonfatality, CONNECT serving through
 * the policy dialer, refill after loss, stop propagation, the pool-registry
 * transition gates (pending -> ready / dial-failure / lost, ready -> lost /
 * stream, stop-during-dial, no counter drift) and the env parsing.
 *
 * Bun 1.4.5 note (found while rewriting this file, since fixed in the
 * ingress): the node:http client automatically appends `Content-Length: 0`
 * to an empty POST, so the real manager's phase-1 request always carries
 * that header. The real navigator ingress now accepts a zero Content-Length
 * as an empty body (and still rejects non-zero/malformed Content-Length and
 * any Transfer-Encoding); this fake ingress mirrors that rule so the
 * manager's own behavior can be tested.
 */
import { afterAll, beforeAll, describe, expect, setSystemTime, test } from "bun:test";
import { X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import {
  EGRESS_HEADER_ERROR,
  EGRESS_HEADER_EXCLAVE_ID,
  EGRESS_HEADER_GRANT_EXPIRES_AT,
  EGRESS_HEADER_HUB_BOOT_ID,
  EGRESS_HEADER_SESSION_ID,
  EGRESS_READY_PATH,
  EGRESS_READY_POOL_CAP,
  EGRESS_UPGRADE_TOKEN,
  type EgressGrant,
} from "@muzzle/protocol/egress-policy";
import { spkiPinOfCertificate } from "@muzzle/protocol/x509";
import {
  DEFAULT_POOL_SIZE,
  defaultDialIngress,
  EgressManager,
  egressOptionsFromEnv,
  MAX_POOL_SIZE,
  READY_TIMEOUT_MS,
  reasonPhrase,
} from "./manager";
import { EgressPoolRegistry } from "./pool-registry";

const hasOpenssl = Bun.which("openssl") !== null;

const SESSION_ID = "bs_mgr-1";
const EXCLAVE_ID = "ex_mgr-1";
const TOKEN = "a".repeat(64);
const HUB_BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";

interface Phase1Request {
  method: string;
  path: string;
  headers: Record<string, string>;
}

type Phase1Answer = "accept" | { status: number; code: string };

function parseHead(head: string): { line: string; headers: Record<string, string> } {
  const lines = head.split("\r\n");
  const headers: Record<string, string> = {};
  for (const line of lines.slice(1)) {
    if (line === "") break;
    const idx = line.indexOf(":");
    if (idx === -1) continue;
    headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
  }
  return { line: lines[0] ?? "", headers };
}

function parsePhase1Request(head: string): Phase1Request {
  const { line, headers } = parseHead(head);
  const [method = "", path = ""] = line.split(" ");
  return { method, path, headers };
}

/**
 * Read one HTTP head (up to CRLFCRLF) off a socket. The socket is paused
 * before resolving and any coalesced bytes after the head are unshifted
 * back, so a following raw pipe loses nothing.
 */
function readHead(sock: tls.TLSSocket, label: string, timeoutMs = 5_000): Promise<string> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const cleanup = (): void => {
      clearTimeout(timer);
      sock.off("data", onData);
      sock.off("close", onClose);
      sock.off("error", onClose);
    };
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`${label} timed out`));
    }, timeoutMs);
    const onData = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      cleanup();
      sock.pause();
      const rest = buf.subarray(idx + 4);
      if (rest.length > 0) sock.unshift(rest);
      resolve(buf.subarray(0, idx + 4).toString("latin1"));
    };
    const onClose = (): void => {
      cleanup();
      reject(new Error(`${label}: socket closed`));
    };
    sock.on("data", onData);
    sock.once("close", onClose);
    sock.once("error", onClose);
    // A previous readHead pauses the socket after its head; attaching a
    // 'data' listener does NOT resume an explicitly paused socket (Bun
    // 1.4.5), so resume explicitly or the next head is never read.
    sock.resume();
  });
}

/** Read exactly `n` payload bytes off a (paused) socket, then resume-read. */
function readPayload(sock: tls.TLSSocket, n: number, timeoutMs = 5_000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("readPayload timed out"));
    }, timeoutMs);
    const cleanup = (): void => {
      clearTimeout(timer);
      sock.off("data", onData);
    };
    const onData = (chunk: Buffer): void => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length < n) return;
      cleanup();
      resolve(buf.subarray(0, n));
    };
    sock.on("data", onData);
    sock.resume();
  });
}

/**
 * Fake navigator ingress speaking the HTTP wire with raw parsing (no
 * http.Server on the fake side, so no parser-detach questions). Phase 1:
 * raw-read the POST /egress/ready upgrade head, answer 101 (park) or an
 * error status with X-Muzzle-Error. Phase 2: claimConnect() writes a raw
 * CONNECT over a parked socket and raw-reads the manager's answer.
 */
class FakeIngress {
  readonly conns = new Set<tls.TLSSocket>();
  /** Monotonic count of accepted TLS connections (survives socket closes). */
  acceptedCount = 0;
  readonly parked: Array<{ sock: tls.TLSSocket; sessionId: string }> = [];
  readonly phase1Requests: Phase1Request[] = [];
  /** Override per test; undefined return falls through to the default answer. */
  phase1Handler: ((req: Phase1Request) => Phase1Answer | undefined) | null = null;
  /** Accept TLS but never answer phase 1 (waitReady-timeout test). */
  silent = false;
  private server: tls.Server | null = null;
  port = 0;

  constructor(
    private readonly keyPath: string,
    private readonly certPath: string,
    private readonly expectedToken: string,
  ) {}

  async start(): Promise<void> {
    this.server = tls.createServer(
      {
        key: readFileSync(this.keyPath),
        cert: readFileSync(this.certPath),
        allowHalfOpen: true,
      },
      (sock) => this.onConnection(sock),
    );
    await new Promise<void>((resolve) => {
      this.server?.listen(0, "127.0.0.1", () => resolve());
    });
    const address = this.server.address();
    this.port = typeof address === "object" && address !== null ? address.port : 0;
  }

  private onConnection(sock: tls.TLSSocket): void {
    this.acceptedCount += 1;
    this.conns.add(sock);
    const cleanup = (): void => {
      this.conns.delete(sock);
      const idx = this.parked.findIndex((p) => p.sock === sock);
      if (idx !== -1) this.parked.splice(idx, 1);
    };
    // allowHalfOpen: a peer destroy surfaces as 'end', not 'close' — clean
    // up on both or dead conns linger in the parked list.
    sock.once("close", cleanup);
    sock.once("end", () => {
      cleanup();
      sock.destroy();
    });
    sock.on("error", () => {});
    void this.handlePhase1(sock).catch(() => {
      cleanup();
      sock.destroy();
    });
  }

  private defaultAnswer(req: Phase1Request): Phase1Answer {
    if (req.method !== "POST" || req.path !== EGRESS_READY_PATH) {
      return { status: 400, code: "bad_request" };
    }
    const connection = (req.headers.connection ?? "").toLowerCase();
    const upgrade = (req.headers.upgrade ?? "").toLowerCase();
    if (!connection.includes("upgrade") || upgrade !== EGRESS_UPGRADE_TOKEN) {
      return { status: 400, code: "bad_request" };
    }
    for (const header of [
      EGRESS_HEADER_SESSION_ID,
      EGRESS_HEADER_EXCLAVE_ID,
      EGRESS_HEADER_HUB_BOOT_ID,
      EGRESS_HEADER_GRANT_EXPIRES_AT,
    ]) {
      if (req.headers[header] === undefined) return { status: 400, code: "bad_request" };
    }
    if (req.headers.authorization !== `Bearer ${this.expectedToken}`) {
      return { status: 401, code: "auth" };
    }
    // NOTE: a zero Content-Length is accepted as an empty body, mirroring
    // the fixed real ingress (Bun's http client auto-appends it to empty
    // POSTs — see the file-header note).
    return "accept";
  }

  private async handlePhase1(sock: tls.TLSSocket): Promise<void> {
    if (this.silent) return; // hold the connection open without answering
    const head = await readHead(sock, "phase-1 request");
    const req = parsePhase1Request(head);
    this.phase1Requests.push(req);
    const answer = this.phase1Handler?.(req) ?? this.defaultAnswer(req);
    if (answer === "accept") {
      sock.write(
        "HTTP/1.1 101 Switching Protocols\r\n" +
          `Connection: Upgrade\r\nUpgrade: ${EGRESS_UPGRADE_TOKEN}\r\n\r\n`,
      );
      this.parked.push({ sock, sessionId: req.headers[EGRESS_HEADER_SESSION_ID] ?? "" });
      return;
    }
    // Mirror the real ingress: the standard http.STATUS_CODES reason phrase.
    const text = http.STATUS_CODES[answer.status] ?? "Unknown Status";
    sock.end(
      `HTTP/1.1 ${answer.status} ${text}\r\n` +
        `${EGRESS_HEADER_ERROR}: ${answer.code}\r\n` +
        "Connection: close\r\nContent-Length: 0\r\n\r\n",
      () => sock.destroy(),
    );
    const fallback = setTimeout(() => sock.destroy(), 500);
    fallback.unref?.();
  }

  /** Take a parked READY conn of the session without sending anything yet. */
  takeParked(sessionId: string): tls.TLSSocket {
    const idx = this.parked.findIndex((p) => p.sessionId === sessionId && !p.sock.destroyed);
    if (idx === -1) throw new Error(`no parked READY conn for ${sessionId}`);
    const [entry] = this.parked.splice(idx, 1);
    const sock = entry?.sock;
    if (sock === undefined) throw new Error(`no parked READY conn for ${sessionId}`);
    return sock;
  }

  /** Claim a parked READY conn of the session and send a raw CONNECT. */
  async claimConnect(
    sessionId: string,
    authority: string,
  ): Promise<{ status: number; code: string | null; line: string; sock: tls.TLSSocket }> {
    const sock = this.takeParked(sessionId);
    sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`);
    const head = await readHead(sock, "CONNECT response");
    const { line, headers } = parseHead(head);
    const status = Number(line.split(" ")[1] ?? 0);
    return { status, code: headers[EGRESS_HEADER_ERROR] ?? null, line, sock };
  }

  destroyAll(): void {
    for (const sock of [...this.conns]) sock.destroy();
  }

  async stop(): Promise<void> {
    this.destroyAll();
    const server = this.server;
    this.server = null;
    if (server !== null) {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }
}

async function waitFor(fn: () => boolean, timeoutMs: number, label: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    if (fn()) return;
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await new Promise((r) => setTimeout(r, 25));
  }
}

interface Ctx {
  dir: string;
  ingress: FakeIngress;
  target: net.Server;
  targetPort: number;
  grant: EgressGrant;
  otherPin: string;
}

const ctx: Ctx = {} as Ctx;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for the manager tests");
  ctx.dir = mkdtempSync(join(tmpdir(), "muzzle-egress-manager-"));
  const run = (args: string[]): void => {
    const result = Bun.spawnSync({
      cmd: ["openssl", ...args],
      cwd: ctx.dir,
      stdout: "pipe",
      stderr: "pipe",
    });
    if (result.exitCode !== 0) {
      throw new Error(`openssl ${args.join(" ")} failed: ${result.stderr.toString()}`);
    }
  };
  const selfSigned = (name: string): void => {
    run([
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      `${name}.key`,
      "-out",
      `${name}.crt`,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=localhost",
    ]);
  };
  selfSigned("ingress");
  selfSigned("other");

  ctx.ingress = new FakeIngress(join(ctx.dir, "ingress.key"), join(ctx.dir, "ingress.crt"), TOKEN);
  await ctx.ingress.start();

  ctx.target = net.createServer((sock) => {
    sock.on("data", (chunk) => sock.write(chunk));
  });
  await new Promise<void>((resolve) => ctx.target.listen(0, "127.0.0.1", resolve));
  const address = ctx.target.address();
  ctx.targetPort = typeof address === "object" && address !== null ? address.port : 0;

  const pin = spkiPinOfCertificate(new X509Certificate(readFileSync(join(ctx.dir, "ingress.crt"))));
  ctx.otherPin = spkiPinOfCertificate(
    new X509Certificate(readFileSync(join(ctx.dir, "other.crt"))),
  );
  ctx.grant = {
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    token: TOKEN,
    grantExpiresAt: Date.now() + 3_600_000,
    hubBootId: HUB_BOOT_ID,
    ingressHost: "127.0.0.1",
    ingressPort: ctx.ingress.port,
    ingressSpkiPins: [pin],
    allowedPorts: [ctx.targetPort],
  };
});

afterAll(async () => {
  await ctx.ingress.stop();
  await new Promise<void>((resolve) => ctx.target.close(() => resolve()));
  rmSync(ctx.dir, { recursive: true, force: true });
});

function makeManager(overrides: {
  grant?: EgressGrant;
  poolSize?: number;
  allowPrivateTargets?: boolean;
  onStop?: (reason: string) => void;
}): EgressManager {
  return new EgressManager({
    grant: overrides.grant ?? ctx.grant,
    poolSize: overrides.poolSize ?? 2,
    allowPrivateTargets: overrides.allowPrivateTargets ?? true, // test-only: target is loopback
    allowNonEgressPorts: true, // test-only: target is an ephemeral loopback port
    resolveAll: async () => ["127.0.0.1"],
    dialTimeoutMs: 2_000,
    ...(overrides.onStop !== undefined ? { onStop: overrides.onStop } : {}),
  });
}

describe.skipIf(!hasOpenssl)("EgressManager pool (HTTP wire)", () => {
  test("fills the pool to poolSize; waitReady resolves true on the first 101", async () => {
    const sessionId = "bs_fill";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");
    expect(manager.isReady).toBe(true);
    // The fake ingress saw well-formed phase-1 POST upgrades with the grant headers.
    const reqs = ctx.ingress.phase1Requests.filter(
      (r) => r.headers[EGRESS_HEADER_SESSION_ID] === sessionId,
    );
    expect(reqs.length).toBeGreaterThanOrEqual(2);
    for (const req of reqs) {
      expect(req.method).toBe("POST");
      expect(req.path).toBe(EGRESS_READY_PATH);
      expect(req.headers.connection?.toLowerCase()).toContain("upgrade");
      expect(req.headers.upgrade).toBe(EGRESS_UPGRADE_TOKEN);
      expect(req.headers.authorization).toBe(`Bearer ${TOKEN}`);
      expect(req.headers[EGRESS_HEADER_EXCLAVE_ID]).toBe(EXCLAVE_ID);
      expect(req.headers[EGRESS_HEADER_HUB_BOOT_ID]).toBe(HUB_BOOT_ID);
      expect(req.headers[EGRESS_HEADER_GRANT_EXPIRES_AT]).toBe(String(ctx.grant.grantExpiresAt));
    }
    manager.stop("test done");
    expect(manager.isStopped).toBe(true);
    // Stopping is idempotent and answers late waiters false.
    manager.stop("again");
    expect(await manager.waitReady(100)).toBe(false);
  });

  test("waitReady resolves false on timeout when the ingress never answers phase 1", async () => {
    ctx.ingress.silent = true;
    try {
      const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_silent" } });
      manager.start();
      expect(await manager.waitReady(600)).toBe(false);
      // Silence is not fatal: the pool keeps its pending dials and does not stop.
      expect(manager.isStopped).toBe(false);
      expect(manager.readyCount).toBe(0);
      manager.stop("test done");
      expect(await manager.waitReady(100)).toBe(false);
    } finally {
      ctx.ingress.silent = false;
    }
  });

  test("an ingress SPKI pin mismatch is fatal: onStop('pin_mismatch') fires exactly once", async () => {
    const stops: string[] = [];
    const manager = makeManager({
      grant: { ...ctx.grant, sessionId: "bs_pin", ingressSpkiPins: [ctx.otherPin] },
      onStop: (reason) => stops.push(reason),
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(false);
    expect(manager.isStopped).toBe(true);
    expect(stops).toEqual(["pin_mismatch"]);
    const connsBefore = ctx.ingress.conns.size;
    await new Promise((r) => setTimeout(r, 1_200));
    // No reconnect storm: the conn count does not grow back.
    expect(ctx.ingress.conns.size).toBeLessThanOrEqual(connsBefore + 1);
    // stop() after the fatal stop is idempotent — onStop still fired once.
    manager.stop("again");
    expect(stops).toEqual(["pin_mismatch"]);
  });

  test("accepts the presented cert pin as the first entry (current pin)", async () => {
    const currentPin = ctx.grant.ingressSpkiPins[0];
    if (currentPin === undefined) throw new Error("test grant must carry a pin");
    const manager = makeManager({
      grant: {
        ...ctx.grant,
        sessionId: "bs_pin_current",
        ingressSpkiPins: [currentPin, ctx.otherPin],
      },
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    expect(manager.isStopped).toBe(false);
    manager.stop("test done");
  });

  test("accepts the presented cert pin as a later entry (next pin during rotation)", async () => {
    const currentPin = ctx.grant.ingressSpkiPins[0];
    if (currentPin === undefined) throw new Error("test grant must carry a pin");
    const manager = makeManager({
      grant: {
        ...ctx.grant,
        sessionId: "bs_pin_next",
        ingressSpkiPins: [ctx.otherPin, currentPin],
      },
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    expect(manager.isStopped).toBe(false);
    manager.stop("test done");
  });

  test("a 401 auth phase-1 rejection is fatal: stop with onStop reason ready_auth", async () => {
    ctx.ingress.phase1Handler = () => ({ status: 401, code: "auth" });
    try {
      const stops: string[] = [];
      const manager = makeManager({
        grant: { ...ctx.grant, sessionId: "bs_auth" },
        onStop: (reason) => stops.push(reason),
      });
      manager.start();
      expect(await manager.waitReady(5_000)).toBe(false);
      expect(manager.isStopped).toBe(true);
      expect(stops).toEqual(["ready_auth"]);
    } finally {
      ctx.ingress.phase1Handler = null;
    }
  });

  test("other phase-1 error codes remain fatal (410 revoked)", async () => {
    ctx.ingress.phase1Handler = () => ({ status: 410, code: "revoked" });
    try {
      const stops: string[] = [];
      const manager = makeManager({
        grant: { ...ctx.grant, sessionId: "bs_fatal" },
        onStop: (reason) => stops.push(reason),
      });
      manager.start();
      expect(await manager.waitReady(5_000)).toBe(false);
      expect(manager.isStopped).toBe(true);
      expect(stops).toEqual(["ready_revoked"]);
    } finally {
      ctx.ingress.phase1Handler = null;
    }
  });

  test("429 pool_full is nonfatal: backoff refill recovers when the ingress accepts again", async () => {
    ctx.ingress.phase1Handler = () => ({ status: 429, code: "pool_full" });
    const stops: string[] = [];
    const manager = makeManager({
      grant: { ...ctx.grant, sessionId: "bs_poolfull" },
      onStop: (reason) => stops.push(reason),
    });
    try {
      manager.start();
      // Every phase-1 is refused with pool_full: the manager must NOT stop.
      await new Promise((r) => setTimeout(r, 1_500));
      expect(manager.isStopped).toBe(false);
      expect(manager.readyCount).toBe(0);
      expect(stops).toEqual([]);
      // When the navigator-side cap frees, the backoff refill recovers.
      ctx.ingress.phase1Handler = null;
      expect(await manager.waitReady(10_000)).toBe(true);
      expect(manager.isStopped).toBe(false);
      await waitFor(() => manager.readyCount === 2, 5_000, "pool recovery");
    } finally {
      ctx.ingress.phase1Handler = null;
      manager.stop("test done");
    }
  }, 20_000);

  test("refills the pool after a connection drop (backoff-bounded)", async () => {
    const sessionId = "bs_refill";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");
    // Drop one ingress-side parked connection; the manager must re-dial.
    const victim = ctx.ingress.parked.find((p) => p.sessionId === sessionId);
    expect(victim).toBeDefined();
    victim?.sock.destroy();
    await waitFor(() => manager.readyCount === 2, 8_000, "pool refill");
    manager.stop("test done");
  }, 15_000);

  test("stop() answers a pending waitReady waiter false (the terminal-close release)", async () => {
    // browserOpen waits on waitReady; when the Hub tunnel goes terminal the
    // TcpApi stops the manager, and a still-pending waiter must be released
    // false instead of hanging out its full timeout.
    ctx.ingress.silent = true;
    try {
      const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_stop_waiter" } });
      manager.start();
      // The silent ingress never answers phase 1, so this waiter stays
      // pending until stop() releases it — left unresolved it would hang
      // out the full 60 s and blow the test timeout.
      const pending = manager.waitReady(60_000);
      manager.stop("session terminal");
      expect(await pending).toBe(false);
      expect(manager.isStopped).toBe(true);
    } finally {
      ctx.ingress.silent = false;
    }
  });

  test("stop() destroys the parked READY pool sockets and never refills", async () => {
    // Egress cleanup on terminal close: every parked pool connection is
    // torn down (the ingress observes the closes) and the stopped manager
    // dials nothing further.
    const sessionId = "bs_stop_cleanup";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");
    await waitFor(
      () => ctx.ingress.parked.filter((p) => p.sessionId === sessionId).length === 2,
      5_000,
      "parked pool fill",
    );

    manager.stop("session terminal");
    expect(manager.isStopped).toBe(true);
    expect(manager.readyCount).toBe(0);
    // The ingress side observes both parked sockets close.
    await waitFor(
      () => ctx.ingress.parked.filter((p) => p.sessionId === sessionId).length === 0,
      5_000,
      "parked pool teardown",
    );
    // No refill after stop: the phase-1 request count for the session stays put.
    const phase1ForSession = (): number =>
      ctx.ingress.phase1Requests.filter((r) => r.headers[EGRESS_HEADER_SESSION_ID] === sessionId)
        .length;
    const requestsAfterStop = phase1ForSession();
    await new Promise((r) => setTimeout(r, 500));
    expect(phase1ForSession()).toBe(requestsAfterStop);
  });
});

describe.skipIf(!hasOpenssl)("EgressManager CONNECT serving (phase 2)", () => {
  test("serves CONNECT through the policy dialer and pipes raw bytes end-to-end", async () => {
    const sessionId = "bs_connect";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");

    const { status, sock } = await ctx.ingress.claimConnect(
      sessionId,
      `example.com:${ctx.targetPort}`,
    );
    expect(status).toBe(200);
    // Raw pipe: fake ingress -> manager -> policy dialer -> echo target -> back.
    const payload = "ping-through-tunnel";
    sock.write(payload);
    const echoed = await readPayload(sock, payload.length);
    expect(echoed.toString("latin1")).toBe(payload);
    sock.destroy();
    manager.stop("test done");
  });

  test("denies a CONNECT to a disallowed port with 403 policy_denied", async () => {
    const sessionId = "bs_deny";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");

    // Port 1 is not in the grant's allowedPorts: the check-only gate denies
    // before any DNS resolution or dial, and the wire maps bad_port to
    // 403 policy_denied.
    const { status, code, line, sock } = await ctx.ingress.claimConnect(sessionId, "example.com:1");
    expect(status).toBe(403);
    expect(code).toBe("policy_denied");
    expect(line).toBe("HTTP/1.1 403 Forbidden");
    sock.destroy();
    manager.stop("test done");
  });

  test("denies a CONNECT to a non-public answer with 403 policy_denied (dns_denied mapping)", async () => {
    // The resolver returns a private answer and the test-only knob is OFF
    // for this manager. The wire maps the policy denial (dns_denied) to
    // 403 policy_denied.
    const sessionId = "bs_dns";
    const manager = new EgressManager({
      grant: { ...ctx.grant, sessionId },
      poolSize: 1,
      allowPrivateTargets: false,
      allowNonEgressPorts: true, // test-only: target is an ephemeral loopback port
      resolveAll: async () => ["127.0.0.1"],
      dialTimeoutMs: 2_000,
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 1, 5_000, "pool fill");

    const { status, code, sock } = await ctx.ingress.claimConnect(
      sessionId,
      `example.com:${ctx.targetPort}`,
    );
    expect(status).toBe(403);
    expect(code).toBe("policy_denied");
    sock.destroy();
    manager.stop("test done");
  });

  test("answers a malformed CONNECT authority with 400 bad_authority", async () => {
    const sessionId = "bs_badauth";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId }, poolSize: 1 });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 1, 5_000, "pool fill");

    const { status, code, line, sock } = await ctx.ingress.claimConnect(sessionId, "no-port-here");
    expect(status).toBe(400);
    expect(code).toBe("bad_authority");
    expect(line).toBe("HTTP/1.1 400 Bad Request");
    sock.destroy();
    manager.stop("test done");
  });

  test("a CONNECT to a dead target answers 502 dial_failed with the exact status line", async () => {
    // A port that just stopped listening: the policy dial fails, which the
    // wire maps to 502 dial_failed.
    const probe = net.createServer();
    await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
    const address = probe.address();
    const deadPort = typeof address === "object" && address !== null ? address.port : 0;
    await new Promise<void>((resolve) => probe.close(() => resolve()));

    const sessionId = "bs_dialfail";
    const manager = makeManager({
      grant: { ...ctx.grant, sessionId, allowedPorts: [deadPort] },
      poolSize: 1,
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 1, 5_000, "pool fill");

    const { status, code, line, sock } = await ctx.ingress.claimConnect(
      sessionId,
      `example.com:${deadPort}`,
    );
    expect(status).toBe(502);
    expect(code).toBe("dial_failed");
    expect(line).toBe("HTTP/1.1 502 Bad Gateway");
    sock.destroy();
    manager.stop("test done");
  });

  test("revoke propagates: dropped conns re-READY into 410 revoked and stop", async () => {
    const sessionId = "bs_revoke";
    const stops: string[] = [];
    const manager = makeManager({
      grant: { ...ctx.grant, sessionId },
      onStop: (reason) => stops.push(reason),
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");

    // Hub closed the session: the navigator kills the pool and rejects
    // re-READies with 410 revoked.
    ctx.ingress.phase1Handler = (req) =>
      req.headers[EGRESS_HEADER_SESSION_ID] === sessionId
        ? { status: 410, code: "revoked" }
        : undefined;
    ctx.ingress.destroyAll();
    try {
      await waitFor(() => manager.isStopped, 15_000, "manager stop after revoke");
      expect(stops).toEqual(["ready_revoked"]);
      expect(await manager.waitReady(100)).toBe(false);
    } finally {
      ctx.ingress.phase1Handler = null;
    }
  }, 20_000);
});

describe.skipIf(!hasOpenssl)("EgressManager grant expiry (local fail-closed)", () => {
  test("the expiry timer stops the manager at grantExpiresAt (onStop reason grant_expired)", async () => {
    const sessionId = "bs_expiry_timer";
    const stops: string[] = [];
    const grant: EgressGrant = { ...ctx.grant, sessionId, grantExpiresAt: Date.now() + 2_000 };
    const manager = makeManager({ grant, onStop: (reason) => stops.push(reason) });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");
    expect(manager.isStopped).toBe(false);
    // The timer armed at construction stops the pool when the expiry arrives.
    await waitFor(() => manager.isStopped, 8_000, "expiry stop");
    expect(stops).toEqual(["grant_expired"]);
    expect(manager.readyCount).toBe(0);
    expect(await manager.waitReady(100)).toBe(false);
    // No reconnect storm after the expiry stop: no new phase-1 dials.
    const dialsBefore = ctx.ingress.phase1Requests.filter(
      (r) => r.headers[EGRESS_HEADER_SESSION_ID] === sessionId,
    ).length;
    await new Promise((r) => setTimeout(r, 1_200));
    const dialsAfter = ctx.ingress.phase1Requests.filter(
      (r) => r.headers[EGRESS_HEADER_SESSION_ID] === sessionId,
    ).length;
    expect(dialsAfter).toBe(dialsBefore);
    // The expiry stop is idempotent with a later explicit stop().
    manager.stop("test done");
    expect(stops).toEqual(["grant_expired"]);
  }, 20_000);

  test("an already-expired grant fails closed: start() stops the manager and never dials", async () => {
    const sessionId = "bs_expiry_past";
    const stops: string[] = [];
    const grant: EgressGrant = { ...ctx.grant, sessionId, grantExpiresAt: Date.now() - 1_000 };
    const manager = makeManager({ grant, onStop: (reason) => stops.push(reason) });
    // Construction arms the expiry timer but must not stop synchronously:
    // onStop evicts the manager from TcpApi's registry, which registers it
    // only after construction returns.
    expect(manager.isStopped).toBe(false);
    manager.start();
    // The local gate refuses to start any dial at/after the grant expiry.
    expect(manager.isStopped).toBe(true);
    expect(stops).toEqual(["grant_expired"]);
    expect(await manager.waitReady(100)).toBe(false);
    await new Promise((r) => setTimeout(r, 300));
    expect(
      ctx.ingress.phase1Requests.filter((r) => r.headers[EGRESS_HEADER_SESSION_ID] === sessionId),
    ).toEqual([]);
    manager.stop("test done");
    expect(stops).toEqual(["grant_expired"]);
  });

  test("a CONNECT at/after grant expiry is refused locally with 403 policy_denied", async () => {
    const sessionId = "bs_expiry_stream";
    // Long fuse: the real-time expiry timer must not fire during the test.
    const grant: EgressGrant = { ...ctx.grant, sessionId, grantExpiresAt: Date.now() + 60_000 };
    const manager = makeManager({ grant });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");
    try {
      // Freeze Date.now() at the expiry instant (real timers keep running,
      // so the expiry timer has NOT fired and the manager is not stopped):
      // the local gate must refuse the new stream on its own, without
      // waiting for the navigator-side rejection.
      setSystemTime(grant.grantExpiresAt);
      const { status, code, sock } = await ctx.ingress.claimConnect(
        sessionId,
        `example.com:${ctx.targetPort}`,
      );
      expect(status).toBe(403);
      expect(code).toBe("policy_denied");
      sock.destroy();
    } finally {
      setSystemTime();
      manager.stop("test done");
    }
  });
});

describe.skipIf(!hasOpenssl)("EgressManager phase-2 HTTP hardening", () => {
  test("a non-CONNECT request gets 405 + Connection: close and the socket closes", async () => {
    const sessionId = "bs_nonconnect";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId }, poolSize: 1 });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 1, 5_000, "pool fill");

    const sock = ctx.ingress.takeParked(sessionId);
    sock.write("GET /egress/ready HTTP/1.1\r\nHost: example.com\r\n\r\n");
    const head = await readHead(sock, "non-CONNECT response");
    const { line, headers } = parseHead(head);
    expect(line).toBe("HTTP/1.1 405 Method Not Allowed");
    expect(headers.connection?.toLowerCase()).toBe("close");
    await waitFor(() => sock.destroyed, 5_000, "socket close after 405");
    manager.stop("test done");
  });

  test("an oversized phase-2 head (over the 8192-byte cap) is rejected with 431 and the socket closes", async () => {
    const sessionId = "bs_bighead";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId }, poolSize: 1 });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 1, 5_000, "pool fill");

    const sock = ctx.ingress.takeParked(sessionId);
    // A 9000-byte header value: over the phase-2 maxHeaderSize cap.
    sock.write(`GET / HTTP/1.1\r\nHost: x\r\nX-Big: ${"a".repeat(9000)}\r\n\r\n`);
    const head = await readHead(sock, "oversized-head response");
    const { line, headers } = parseHead(head);
    expect(line).toBe("HTTP/1.1 431 Request Header Fields Too Large");
    expect(headers.connection?.toLowerCase()).toBe("close");
    await waitFor(() => sock.destroyed, 5_000, "socket close after 431");
    manager.stop("test done");
  });

  test("a normal CONNECT still succeeds under the 8192-byte head cap (wire contract stable)", async () => {
    const sessionId = "bs_capconnect";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId }, poolSize: 1 });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 1, 5_000, "pool fill");

    const { status, sock } = await ctx.ingress.claimConnect(
      sessionId,
      `example.com:${ctx.targetPort}`,
    );
    expect(status).toBe(200);
    sock.destroy();
    manager.stop("test done");
  });
});

describe.skipIf(!hasOpenssl)("EgressManager hardening", () => {
  test("defaultDialIngress bounds a blackholed TLS handshake with the dial timeout", async () => {
    // A TCP server that accepts and never answers the TLS ClientHello:
    // secureConnect never fires, so only the dial timeout can unblock.
    const held: net.Socket[] = [];
    const blackhole = net.createServer((sock) => {
      held.push(sock);
      sock.on("error", () => {});
      // Hold the socket open without reading or writing.
    });
    await new Promise<void>((resolve) => blackhole.listen(0, "127.0.0.1", resolve));
    const address = blackhole.address();
    const blackholePort = typeof address === "object" && address !== null ? address.port : 0;
    try {
      const grant: EgressGrant = {
        ...ctx.grant,
        sessionId: "bs_blackhole",
        ingressHost: "127.0.0.1",
        ingressPort: blackholePort,
      };
      const started = Date.now();
      await expect(defaultDialIngress(grant, 300)).rejects.toThrow(/timed out/);
      expect(Date.now() - started).toBeLessThan(5_000);
    } finally {
      // Destroy the held server-side sockets so close() cannot hang on them.
      for (const sock of held) sock.destroy();
      await new Promise<void>((resolve) => blackhole.close(() => resolve()));
    }
  });

  test("MAX_POOL_SIZE is aligned with the navigator READY cap (the shared constant, not a literal)", () => {
    // Both sides derive from EGRESS_READY_POOL_CAP (@muzzle/protocol/
    // egress-policy): the client pool cap here and the navigator's
    // MAX_READY_PER_SESSION. Comparing against the canonical constant (not a
    // literal 8) is what keeps the two sides aligned when the cap changes.
    expect(MAX_POOL_SIZE).toBe(EGRESS_READY_POOL_CAP);
  });
});

describe("egressOptionsFromEnv", () => {
  test("defaults when the env vars are absent", () => {
    const opts = egressOptionsFromEnv({});
    expect(opts.poolSize).toBe(DEFAULT_POOL_SIZE);
    expect(opts.readyTimeoutMs).toBe(READY_TIMEOUT_MS);
    expect(opts.allowPrivateTargets).toBe(false);
  });

  test("MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: '1' => true, '0' or absent => false", () => {
    expect(
      egressOptionsFromEnv({ MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: "1" }).allowPrivateTargets,
    ).toBe(true);
    expect(
      egressOptionsFromEnv({ MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: "0" }).allowPrivateTargets,
    ).toBe(false);
    expect(egressOptionsFromEnv({}).allowPrivateTargets).toBe(false);
  });

  test("a non-string AllowPrivate input does not throw (fixed DTO decorator order)", () => {
    // Regression guard: @IsString must run before the string transforms,
    // so a non-string env value fails validation instead of throwing.
    const env = { MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: 1 as unknown as string };
    expect(() => egressOptionsFromEnv(env)).not.toThrow();
    expect(egressOptionsFromEnv(env).allowPrivateTargets).toBe(false);
  });

  test("an out-of-vocabulary AllowPrivate value is refused", () => {
    expect(
      egressOptionsFromEnv({ MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: "yes" }).allowPrivateTargets,
    ).toBe(false);
  });

  test("pool size parsing: valid values pass, invalid ones fall back to the default", () => {
    expect(egressOptionsFromEnv({ MUZZLE_EGRESS_POOL_SIZE: "3" }).poolSize).toBe(3);
    expect(egressOptionsFromEnv({ MUZZLE_EGRESS_POOL_SIZE: "99" }).poolSize).toBe(
      DEFAULT_POOL_SIZE,
    );
    expect(egressOptionsFromEnv({ MUZZLE_EGRESS_POOL_SIZE: "abc" }).poolSize).toBe(
      DEFAULT_POOL_SIZE,
    );
    expect(egressOptionsFromEnv({ MUZZLE_EGRESS_POOL_SIZE: "" }).poolSize).toBe(DEFAULT_POOL_SIZE);
  });

  test("ready timeout parsing honors the 1s..600s bounds", () => {
    expect(egressOptionsFromEnv({ MUZZLE_EGRESS_READY_TIMEOUT_MS: "5000" }).readyTimeoutMs).toBe(
      5_000,
    );
    expect(egressOptionsFromEnv({ MUZZLE_EGRESS_READY_TIMEOUT_MS: "10" }).readyTimeoutMs).toBe(
      READY_TIMEOUT_MS,
    );
  });

  test("production gate: NODE_ENV=production refuses ALLOW_PRIVATE_TARGETS=1 without the allowance", () => {
    expect(() =>
      egressOptionsFromEnv({
        NODE_ENV: "production",
        MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: "1",
      }),
    ).toThrow(/MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS/);
    expect(() =>
      egressOptionsFromEnv({
        NODE_ENV: "production",
        MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: "1",
      }),
    ).toThrow(/MUZZLE_ALLOW_INSECURE_KNOBS/);
  });

  test("production gate: the explicit harness allowance lifts the production refusal", () => {
    const opts = egressOptionsFromEnv({
      NODE_ENV: "production",
      MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: "1",
      MUZZLE_ALLOW_INSECURE_KNOBS: "1",
    });
    expect(opts.allowPrivateTargets).toBe(true);
  });

  test("production gate: dev/test modes never refuse the knob", () => {
    expect(
      egressOptionsFromEnv({ MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: "1" }).allowPrivateTargets,
    ).toBe(true);
    expect(
      egressOptionsFromEnv({
        NODE_ENV: "test",
        MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: "1",
      }).allowPrivateTargets,
    ).toBe(true);
    expect(
      egressOptionsFromEnv({
        NODE_ENV: "development",
        MUZZLE_EGRESS_ALLOW_PRIVATE_TARGETS: "1",
      }).allowPrivateTargets,
    ).toBe(true);
  });

  test("production gate: production without the knob enabled starts clean", () => {
    expect(() => egressOptionsFromEnv({ NODE_ENV: "production" })).not.toThrow();
    expect(egressOptionsFromEnv({ NODE_ENV: "production" }).allowPrivateTargets).toBe(false);
  });
});

describe.skipIf(!hasOpenssl)("EgressManager teardown robustness (crash defense)", () => {
  test("stop() survives a throwing onStop callback (no uncaught exception)", () => {
    // stop() runs from timer and event callbacks; a throwing subscriber must
    // not escape as an uncaughtException that kills the stdio process.
    const manager = makeManager({
      grant: { ...ctx.grant, sessionId: "bs_stop_throws" },
      onStop: () => {
        throw new Error("subscriber exploded");
      },
    });
    expect(() => manager.stop("test")).not.toThrow();
    expect(manager.isStopped).toBe(true);
    // Idempotent even after the throwing callback.
    expect(() => manager.stop("again")).not.toThrow();
  });

  test("stop() on a never-started manager is safe and idempotent", () => {
    const manager = makeManager({ grant: { ...ctx.grant, sessionId: "bs_never_started" } });
    expect(() => manager.stop("test")).not.toThrow();
    expect(() => manager.stop("again")).not.toThrow();
    expect(manager.isStopped).toBe(true);
  });
});

describe("EgressPoolRegistry (canonical pool state)", () => {
  test("pending -> ready: markAvailable moves an entry from pending to available", () => {
    const registry = new EgressPoolRegistry();
    const first = registry.addPending();
    const second = registry.addPending();
    expect(registry.counts()).toEqual({ pending: 2, available: 0, stream: 0, total: 2 });
    registry.markAvailable(first);
    expect(registry.counts()).toEqual({ pending: 1, available: 1, stream: 0, total: 2 });
    registry.markAvailable(second);
    expect(registry.counts()).toEqual({ pending: 0, available: 2, stream: 0, total: 2 });
    // Off-phase transitions are guarded no-ops: no double counting.
    registry.markAvailable(first);
    expect(registry.counts()).toEqual({ pending: 0, available: 2, stream: 0, total: 2 });
  });

  test("pending -> dial failure/lost: remove() drops a pending entry exactly once", () => {
    const registry = new EgressPoolRegistry();
    const failedDial = registry.addPending();
    const lostConn = registry.addPending();
    const survivor = registry.addPending();
    // Dial failure and connection loss both drop the pending entry; the
    // tracked flag lets the loss handler avoid a second backoff refill.
    expect(registry.remove(failedDial)).toBe(true);
    expect(registry.remove(failedDial)).toBe(false);
    expect(registry.remove(lostConn)).toBe(true);
    expect(registry.counts()).toEqual({ pending: 1, available: 0, stream: 0, total: 1 });
    expect(registry.remove(survivor)).toBe(true);
    expect(registry.counts()).toEqual({ pending: 0, available: 0, stream: 0, total: 0 });
  });

  test("ready -> lost: remove() drops an available entry", () => {
    const registry = new EgressPoolRegistry();
    const entry = registry.addPending();
    registry.markAvailable(entry);
    expect(registry.counts().available).toBe(1);
    expect(registry.remove(entry)).toBe(true);
    expect(registry.counts()).toEqual({ pending: 0, available: 0, stream: 0, total: 0 });
  });

  test("ready -> stream: claimForStream moves an available entry out of the pool", () => {
    const registry = new EgressPoolRegistry();
    const claimed = registry.addPending();
    const parked = registry.addPending();
    registry.markAvailable(claimed);
    registry.markAvailable(parked);
    registry.claimForStream(claimed);
    expect(registry.counts()).toEqual({ pending: 0, available: 1, stream: 1, total: 2 });
    // Guarded no-ops: a stream entry is not claimed twice, and a pending
    // entry (phase-1 still in flight) cannot be claimed at all.
    registry.claimForStream(claimed);
    const pending = registry.addPending();
    registry.claimForStream(pending);
    expect(registry.counts()).toEqual({ pending: 1, available: 1, stream: 1, total: 3 });
  });

  test("attachSocket + findBySocket: the iterable socket lookup replaces the WeakMap", () => {
    const registry = new EgressPoolRegistry();
    const entry = registry.addPending();
    const socket = {} as unknown as tls.TLSSocket;
    const other = {} as unknown as tls.TLSSocket;
    expect(registry.findBySocket(socket)).toBeUndefined();
    registry.attachSocket(entry, socket);
    // The phase is unchanged: the connection is still pending until the 101.
    expect(entry.phase).toBe("pending");
    expect(registry.findBySocket(socket)).toBe(entry);
    expect(registry.findBySocket(other)).toBeUndefined();
    registry.remove(entry);
    expect(registry.findBySocket(socket)).toBeUndefined();
  });

  test("stop-during-dial: clearAndDestroyAll destroys attached sockets and zeroes the counts", () => {
    const registry = new EgressPoolRegistry();
    const midDial = registry.addPending(); // dial still in flight: no socket yet
    const ready = registry.addPending();
    registry.markAvailable(ready);
    let destroyed = 0;
    const socket = {
      destroy: () => {
        destroyed += 1;
      },
    } as unknown as tls.TLSSocket;
    registry.attachSocket(ready, socket);
    const errors: unknown[] = [];
    registry.clearAndDestroyAll((error) => errors.push(error));
    expect(destroyed).toBe(1);
    expect(errors).toEqual([]);
    expect(registry.counts()).toEqual({ pending: 0, available: 0, stream: 0, total: 0 });
    expect(registry.size).toBe(0);
    // The mid-dial entry had no socket: nothing to destroy here — the
    // manager destroys that socket when its dial resolves after stop().
    expect(midDial.socket).toBeNull();
  });

  test("clearAndDestroyAll survives a throwing destroy (stop() crash defense)", () => {
    const registry = new EgressPoolRegistry();
    const entry = registry.addPending();
    const socket = {
      destroy: () => {
        throw new Error("boom");
      },
    } as unknown as tls.TLSSocket;
    registry.attachSocket(entry, socket);
    const errors: unknown[] = [];
    expect(() => registry.clearAndDestroyAll((error) => errors.push(error))).not.toThrow();
    expect(errors).toHaveLength(1);
    expect(registry.size).toBe(0);
  });

  test("no counter drift: a mixed transition sequence keeps the derived counts exact", () => {
    const registry = new EgressPoolRegistry();
    const streamBound = registry.addPending();
    const lostReady = registry.addPending();
    const failedDial = registry.addPending();
    const parked = registry.addPending();
    registry.markAvailable(streamBound);
    registry.markAvailable(lostReady);
    registry.markAvailable(parked);
    registry.claimForStream(streamBound); // ready -> stream
    registry.remove(lostReady); // ready -> lost
    registry.remove(failedDial); // pending -> dial failure
    const replacement = registry.addPending(); // refill dial
    registry.markAvailable(replacement); // pending -> ready
    expect(registry.counts()).toEqual({ pending: 0, available: 2, stream: 1, total: 3 });
    // Iterating the canonical entries agrees with the derived counts.
    let pending = 0;
    let available = 0;
    let stream = 0;
    for (const entry of registry) {
      if (entry.phase === "pending") pending += 1;
      else if (entry.phase === "available") available += 1;
      else stream += 1;
    }
    expect({ pending, available, stream }).toEqual({ pending: 0, available: 2, stream: 1 });
    expect(registry.pendingCount).toBe(0);
    expect(registry.availableCount).toBe(2);
    registry.clearAndDestroyAll();
    expect(registry.counts().total).toBe(0);
  });
});

describe.skipIf(!hasOpenssl)("EgressManager pool registry transitions (behavioral)", () => {
  test("pending -> dial failure: backoff refill recovers to exactly poolSize (no drift)", async () => {
    const sessionId = "bs_dialfail_recover";
    let attempts = 0;
    const manager = new EgressManager({
      grant: { ...ctx.grant, sessionId },
      poolSize: 2,
      allowPrivateTargets: true, // test-only: target is loopback
      allowNonEgressPorts: true, // test-only: target is an ephemeral loopback port
      resolveAll: async () => ["127.0.0.1"],
      dialTimeoutMs: 2_000,
      dialIngress: async (grant) => {
        attempts += 1;
        if (attempts <= 2) throw new Error("dial refused");
        return defaultDialIngress(grant, 2_000);
      },
    });
    manager.start();
    // The first two pending dials fail: no READY, no stop, backoff refill.
    await waitFor(() => attempts >= 2, 5_000, "initial dial failures");
    expect(manager.isStopped).toBe(false);
    expect(manager.readyCount).toBe(0);
    // The backoff refill re-dials; the pool recovers to EXACTLY poolSize —
    // a drifted pending counter would overshoot or stall the refill.
    expect(await manager.waitReady(15_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool recovery");
    await new Promise((r) => setTimeout(r, 400));
    expect(manager.readyCount).toBe(2);
    expect(manager.isStopped).toBe(false);
    manager.stop("test done");
  }, 25_000);

  test("pending -> lost during phase 1: the dropped dial is re-dialed without counter drift", async () => {
    const sessionId = "bs_pending_lost";
    const acceptedBefore = ctx.ingress.acceptedCount;
    ctx.ingress.silent = true;
    const manager = makeManager({ grant: { ...ctx.grant, sessionId } });
    try {
      manager.start();
      // The dials complete TLS but phase 1 is never answered: the
      // connections sit PENDING (readyCount stays 0 while dials are held).
      await waitFor(
        () => ctx.ingress.acceptedCount >= acceptedBefore + 2,
        5_000,
        "pending dials held",
      );
      expect(manager.readyCount).toBe(0);
      expect(manager.isStopped).toBe(false);
      // The ingress drops the pending connections: onLoss fires while pending.
      ctx.ingress.destroyAll();
      // Answer phase 1 from now on; the backoff refill re-dials and the pool
      // fills to EXACTLY poolSize (a drifted counter would overshoot or stall).
      ctx.ingress.silent = false;
      expect(await manager.waitReady(15_000)).toBe(true);
      await waitFor(() => manager.readyCount === 2, 5_000, "pool fill after pending loss");
      const parkedFor = () => ctx.ingress.parked.filter((p) => p.sessionId === sessionId).length;
      await waitFor(() => parkedFor() === 2, 5_000, "parked pool fill");
      await new Promise((r) => setTimeout(r, 400));
      expect(manager.readyCount).toBe(2);
      expect(parkedFor()).toBe(2);
    } finally {
      ctx.ingress.silent = false;
      manager.stop("test done");
    }
  }, 25_000);

  test("ready -> lost: a dropped READY conn leaves the pool and the refill restores exactly poolSize", async () => {
    const sessionId = "bs_ready_lost";
    const manager = makeManager({ grant: { ...ctx.grant, sessionId } });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");
    const parkedFor = () => ctx.ingress.parked.filter((p) => p.sessionId === sessionId).length;
    await waitFor(() => parkedFor() === 2, 5_000, "parked pool fill");
    // Drop one parked READY conn ingress-side; onLoss fires while available.
    const victim = ctx.ingress.parked.find((p) => p.sessionId === sessionId);
    expect(victim).toBeDefined();
    victim?.sock.destroy();
    await waitFor(() => manager.readyCount === 1, 5_000, "ready count drops");
    // The backoff refill re-dials; the pool returns to EXACTLY poolSize.
    await waitFor(() => manager.readyCount === 2 && parkedFor() === 2, 8_000, "pool refill");
    await new Promise((r) => setTimeout(r, 400));
    expect(manager.readyCount).toBe(2);
    expect(parkedFor()).toBe(2);
    manager.stop("test done");
  }, 20_000);

  test("ready -> stream: the CONNECT claim frees a pool slot and the debounce refill restores it", async () => {
    const sessionId = "bs_ready_stream";
    let dials = 0;
    const manager = new EgressManager({
      grant: { ...ctx.grant, sessionId },
      poolSize: 2,
      allowPrivateTargets: true, // test-only: target is loopback
      allowNonEgressPorts: true, // test-only: target is an ephemeral loopback port
      resolveAll: async () => ["127.0.0.1"],
      dialTimeoutMs: 2_000,
      // Slow replacement dials keep the post-claim count observable.
      dialIngress: async (grant) => {
        dials += 1;
        if (dials > 2) await new Promise((r) => setTimeout(r, 300));
        return defaultDialIngress(grant, 2_000);
      },
    });
    manager.start();
    expect(await manager.waitReady(5_000)).toBe(true);
    await waitFor(() => manager.readyCount === 2, 5_000, "pool fill");
    const { status, sock } = await ctx.ingress.claimConnect(
      sessionId,
      `example.com:${ctx.targetPort}`,
    );
    expect(status).toBe(200);
    // The claim moved the conn out of the available pool at CONNECT time;
    // the slow replacement dial keeps the count at 1 long enough to observe.
    await waitFor(() => manager.readyCount === 1, 5_000, "claim drops the ready count");
    // The debounced refill (REFILL_DEBOUNCE_MS) restores exactly poolSize.
    await waitFor(() => manager.readyCount === 2, 5_000, "debounce refill");
    // Stream teardown must not disturb the pool: the replacement was already
    // dialed at claim time, so closing the stream changes no counter.
    sock.destroy();
    await new Promise((r) => setTimeout(r, 400));
    expect(manager.readyCount).toBe(2);
    expect(manager.isStopped).toBe(false);
    manager.stop("test done");
  }, 20_000);

  test("stop-during-dial: a dial resolving after stop() is destroyed and never resurrected", async () => {
    const sessionId = "bs_stop_during_dial";
    const held: Array<(sock: tls.TLSSocket) => void> = [];
    const manager = new EgressManager({
      grant: { ...ctx.grant, sessionId },
      poolSize: 2,
      allowPrivateTargets: true, // test-only: target is loopback
      allowNonEgressPorts: true, // test-only: target is an ephemeral loopback port
      resolveAll: async () => ["127.0.0.1"],
      dialTimeoutMs: 2_000,
      dialIngress: () =>
        new Promise<tls.TLSSocket>((resolve) => {
          held.push(resolve);
        }),
    });
    manager.start();
    // Both pool slots are stuck mid-dial: pending entries with no socket yet.
    await waitFor(() => held.length === 2, 5_000, "dials in flight");
    expect(manager.readyCount).toBe(0);
    expect(manager.isStopped).toBe(false);
    manager.stop("session terminal");
    expect(manager.isStopped).toBe(true);
    // The dials resolve AFTER stop(): each late socket must be destroyed
    // immediately and must not resurrect the pool or move any counter.
    const lateSocks: tls.TLSSocket[] = [];
    for (const resolve of held) {
      const sock = await defaultDialIngress(ctx.grant, 2_000);
      lateSocks.push(sock);
      resolve(sock);
    }
    await waitFor(() => lateSocks.every((s) => s.destroyed), 5_000, "late dials destroyed");
    expect(manager.readyCount).toBe(0);
    // No refill after stop: no new dial starts and no phase-1 request is sent.
    await new Promise((r) => setTimeout(r, 400));
    expect(held.length).toBe(2);
    expect(
      ctx.ingress.phase1Requests.filter((r) => r.headers[EGRESS_HEADER_SESSION_ID] === sessionId),
    ).toEqual([]);
    manager.stop("again");
  }, 20_000);
});

describe("reasonPhrase", () => {
  test("maps the wired statuses to their standard http.STATUS_CODES phrases", () => {
    expect(reasonPhrase(400)).toBe("Bad Request");
    expect(reasonPhrase(403)).toBe("Forbidden");
    expect(reasonPhrase(405)).toBe("Method Not Allowed");
    expect(reasonPhrase(431)).toBe("Request Header Fields Too Large");
    expect(reasonPhrase(502)).toBe("Bad Gateway");
  });

  test("a status without a standard phrase falls back to Unknown Status", () => {
    expect(reasonPhrase(999)).toBe("Unknown Status");
    expect(reasonPhrase(799)).toBe("Unknown Status");
  });
});
