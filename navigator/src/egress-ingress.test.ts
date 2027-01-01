/**
 * Unit tests for the navigator egress ingress (navigator/src/egress-ingress.ts)
 * on the HTTP wire: phase 1 is a standard HTTP `POST /egress/ready` with
 * `Connection: Upgrade` + `Upgrade: muzzle-egress-connect` and the grant
 * headers; phase 2 is a standard HTTP `CONNECT <authority>` sent by the
 * ingress over the parked socket.
 *
 * The tests start the real TLS listener on an ephemeral loopback port with a
 * throwaway openssl certificate and drive it with raw TLS client sockets
 * playing the exclave role. Requests/responses are written and read as raw
 * HTTP bytes on the wire (no node:http client in the test harness), so the
 * tests stay deterministic. Coverage: 101 parking + READY pool
 * bookkeeping, every phase-1 rejection status (auth 401, boot_id_mismatch
 * 409, revoked/grant_expired 410, pool_full 429, bad_request 400), body
 * framing / method / path rejections, CONNECT negotiation success + error
 * mapping, stale-socket retry (bounded), pre-TLS / pre-auth / header-timeout
 * fail-closed caps derived from the canonical connection registry
 * (egress/conn-registry.ts), grant expiry timer, revoke + tombstone semantics,
 * boot-id staleness and stop() teardown.
 */
import { afterAll, beforeAll, describe, expect, setSystemTime, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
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
  EGRESS_OPEN_STATUS_NO_READY,
  EGRESS_OPEN_STATUS_TIMEOUT,
  EGRESS_READY_ERROR_STATUS,
  EGRESS_READY_PATH,
  EGRESS_UPGRADE_TOKEN,
  EgressOpenError,
  formatConnectAuthority,
  isIngressHost,
  parseConnectAuthority,
} from "@muzzle/protocol/egress-policy";
import { MAX_TIMER_DELAY_MS } from "@muzzle/protocol/vocabulary";
import { IngressConnRegistry } from "./egress/conn-registry";
import { IngressSessionPool } from "./egress/session-pool";
import {
  EgressIngress,
  type EgressIngressOptions,
  type IngressSessionConfig,
  MAX_STALE_RETRIES,
  PHASE1_MAX_HEADER_BYTES,
  reasonPhrase,
} from "./egress-ingress";

const hasOpenssl = Bun.which("openssl") !== null;

const SESSION_ID = "bs_test-1";
const EXCLAVE_ID = "ex_test-1";
const TOKEN = "b".repeat(64);
const HUB_BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const OTHER_BOOT_ID = "999e4567-e89b-42d3-a456-426614174000";
const GRANT_EXPIRES_AT = Date.now() + 3_600_000;

function sessionConfig(overrides: Partial<IngressSessionConfig> = {}): IngressSessionConfig {
  return {
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    token: TOKEN,
    grantExpiresAt: GRANT_EXPIRES_AT,
    hubBootId: HUB_BOOT_ID,
    ...overrides,
  };
}

interface TestCtx {
  dir: string;
  ingress: EgressIngress;
  port: number;
}

const ctx: TestCtx = {} as TestCtx;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for the ingress tests");
  ctx.dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-ingress-"));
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
  run([
    "req",
    "-x509",
    "-newkey",
    "rsa:2048",
    "-keyout",
    "ingress.key",
    "-out",
    "ingress.crt",
    "-days",
    "1",
    "-nodes",
    "-subj",
    "/CN=localhost",
  ]);
  ctx.ingress = new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(ctx.dir, "ingress.key"),
    tlsCertPath: join(ctx.dir, "ingress.crt"),
    openTimeoutMs: 1_000,
  });
  ctx.port = await ctx.ingress.start();
  ctx.ingress.registerSession(sessionConfig());
});

afterAll(async () => {
  await ctx.ingress.stop();
  rmSync(ctx.dir, { recursive: true, force: true });
});

/** A dedicated ingress instance (custom caps/timeouts) on an ephemeral port. */
function makeIngress(options: Partial<EgressIngressOptions> = {}): EgressIngress {
  return new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(ctx.dir, "ingress.key"),
    tlsCertPath: join(ctx.dir, "ingress.crt"),
    ...options,
  });
}

/** Dial the ingress TLS listener and resolve on secureConnect. */
function dial(port: number): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host: "127.0.0.1", port, rejectUnauthorized: false });
    sock.once("secureConnect", () => {
      // Post-handshake errors surface as 'close'; a noop listener keeps a
      // server-side RST from crashing the test process.
      sock.on("error", () => {});
      resolve(sock);
    });
    sock.once("error", reject);
  });
}

/** Raw TCP connect (no TLS) with a noop error listener. */
function rawConnect(port: number): net.Socket {
  const sock = net.connect({ host: "127.0.0.1", port });
  sock.on("error", () => {});
  return sock;
}

/**
 * Buffered reader over a socket's data events. Deadlines use
 * performance.now() (real time) so the helpers keep working while a test has
 * the clock mocked with setSystemTime.
 */
class SockReader {
  private buf = Buffer.alloc(0);
  private readonly waiters: Array<() => void> = [];

  constructor(sock: net.Socket) {
    sock.on("data", (chunk: Buffer) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      for (const wake of this.waiters.splice(0)) wake();
    });
  }

  get bufferedBytes(): number {
    return this.buf.length;
  }

  /** Read through the next occurrence of `marker` (consumed). */
  async readUntil(marker: string, timeoutMs = 3_000): Promise<Buffer> {
    const needle = Buffer.from(marker, "latin1");
    const deadline = performance.now() + timeoutMs;
    for (;;) {
      const idx = this.buf.indexOf(needle);
      if (idx !== -1) {
        const out = this.buf.subarray(0, idx + needle.length);
        this.buf = this.buf.subarray(idx + needle.length);
        return out;
      }
      await this.waitData(deadline, JSON.stringify(marker));
    }
  }

  /** Read exactly `count` bytes (consumed). */
  async readBytes(count: number, timeoutMs = 3_000): Promise<Buffer> {
    const deadline = performance.now() + timeoutMs;
    for (;;) {
      if (this.buf.length >= count) {
        const out = this.buf.subarray(0, count);
        this.buf = this.buf.subarray(count);
        return out;
      }
      await this.waitData(deadline, `${count} bytes`);
    }
  }

  private waitData(deadline: number, what: string): Promise<void> {
    const remaining = deadline - performance.now();
    if (remaining <= 0) {
      return Promise.reject(new Error(`timed out waiting for ${what}`));
    }
    return new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, remaining);
      this.waiters.push(() => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
}

function waitClose(sock: net.Socket, timeoutMs = 3_000): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("socket did not close")), timeoutMs);
    sock.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

/** Poll `cond` until it holds (real-time deadline). */
async function waitFor(cond: () => boolean, label: string, timeoutMs = 3_000): Promise<void> {
  const deadline = performance.now() + timeoutMs;
  while (!cond()) {
    if (performance.now() > deadline) throw new Error(`timed out waiting for ${label}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

/** Await a promise, returning its rejection value (null when it resolves). */
async function captureErr(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
    return null;
  } catch (err) {
    return err;
  }
}

interface ReadyRequestOverrides {
  method?: string;
  path?: string;
  /** Header overrides; null omits the header. */
  headers?: Record<string, string | null>;
  /** Raw bytes appended after the header block (pipelined-body probe). */
  trail?: string;
}

/** Build a raw phase-1 request text (default: a well-formed READY POST). */
function readyRequest(overrides: ReadyRequestOverrides = {}): string {
  const headers: Record<string, string | null> = {
    Host: "ingress.test",
    Connection: "Upgrade",
    Upgrade: EGRESS_UPGRADE_TOKEN,
    Authorization: `Bearer ${TOKEN}`,
    [EGRESS_HEADER_SESSION_ID]: SESSION_ID,
    [EGRESS_HEADER_EXCLAVE_ID]: EXCLAVE_ID,
    [EGRESS_HEADER_HUB_BOOT_ID]: HUB_BOOT_ID,
    [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(GRANT_EXPIRES_AT),
    ...overrides.headers,
  };
  const lines: string[] = [];
  for (const [name, value] of Object.entries(headers)) {
    if (value !== null) lines.push(`${name}: ${value}`);
  }
  const head = `${overrides.method ?? "POST"} ${overrides.path ?? EGRESS_READY_PATH} HTTP/1.1\r\n${lines.join("\r\n")}\r\n\r\n`;
  return head + (overrides.trail ?? "");
}

interface Phase1Result {
  status: number;
  /** The X-Muzzle-Error response header value (null on 101). */
  code: string | null;
  head: string;
  sock: tls.TLSSocket;
  reader: SockReader;
}

/** Write a raw phase-1 request on an established socket and parse the answer. */
async function readPhase1Response(
  sock: tls.TLSSocket,
  reader: SockReader,
  requestText: string,
): Promise<Phase1Result> {
  sock.write(requestText);
  const head = (await reader.readUntil("\r\n\r\n")).toString("latin1");
  const status = Number(/^HTTP\/1\.1 (\d{3})/.exec(head)?.[1] ?? 0);
  const code = new RegExp(`${EGRESS_HEADER_ERROR}: ([^\\r\\n]+)`, "i").exec(head)?.[1] ?? null;
  return { status, code, head, sock, reader };
}

/** Dial + send a raw phase-1 request + parse the answer. */
async function phase1(port: number, requestText: string): Promise<Phase1Result> {
  const sock = await dial(port);
  const reader = new SockReader(sock);
  return readPhase1Response(sock, reader, requestText);
}

/** Dial + send a well-formed READY POST with header overrides. */
function readyPhase1(
  port: number,
  headers: Record<string, string | null> = {},
): Promise<Phase1Result> {
  return phase1(port, readyRequest({ headers }));
}

/** Standard exclave answer to a CONNECT: 200 + optional coalesced bytes. */
function connect200(coalesced = ""): string {
  return `HTTP/1.1 200 Connection Established\r\n\r\n${coalesced}`;
}

/** Standard exclave CONNECT error answer (mirrors the real manager's phrase). */
function connectError(status: number, code: string): string {
  return (
    `HTTP/1.1 ${status} ${http.STATUS_CODES[status] ?? "Unknown Status"}\r\n${EGRESS_HEADER_ERROR}: ${code}\r\n` +
    "Connection: close\r\nContent-Length: 0\r\n\r\n"
  );
}

describe.skipIf(!hasOpenssl)("phase 1: POST /egress/ready upgrade", () => {
  test("a valid READY POST is answered 101 and parked in the READY pool", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_park" }));
    const first = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_park" });
    expect(first.status).toBe(101);
    expect(first.head).toContain("101 Switching Protocols");
    expect(first.head.toLowerCase()).toContain(`upgrade: ${EGRESS_UPGRADE_TOKEN}`);
    expect(first.code).toBeNull();
    expect(ctx.ingress.readyCount("bs_park")).toBe(1);

    const second = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_park" });
    expect(second.status).toBe(101);
    expect(ctx.ingress.readyCount("bs_park")).toBe(2);

    first.sock.destroy();
    second.sock.destroy();
    // A parked socket whose peer disappears must leave the pool.
    await waitFor(() => ctx.ingress.readyCount("bs_park") === 0, "pool drains on peer loss");
  });

  test("bad token is answered 401 auth", async () => {
    const res = await readyPhase1(ctx.port, { Authorization: `Bearer ${"c".repeat(64)}` });
    expect(res.status).toBe(401);
    expect(res.code).toBe("auth");
    expect(res.head.startsWith("HTTP/1.1 401 Unauthorized\r\n")).toBe(true);
    res.sock.destroy();
  });

  test("unknown session id is answered 401 auth (no enumeration oracle)", async () => {
    const res = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_unknown" });
    expect(res.status).toBe(401);
    expect(res.code).toBe("auth");
    res.sock.destroy();
  });

  test("wrong exclaveId is answered 401 auth", async () => {
    const res = await readyPhase1(ctx.port, { [EGRESS_HEADER_EXCLAVE_ID]: "ex_other" });
    expect(res.status).toBe(401);
    expect(res.code).toBe("auth");
    res.sock.destroy();
  });

  test("a grantExpiresAt that does not match the registration is 401 auth", async () => {
    const res = await readyPhase1(ctx.port, {
      [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(GRANT_EXPIRES_AT + 1_000),
    });
    expect(res.status).toBe(401);
    expect(res.code).toBe("auth");
    res.sock.destroy();
  });

  test("wrong hubBootId is answered 409 boot_id_mismatch", async () => {
    const res = await readyPhase1(ctx.port, { [EGRESS_HEADER_HUB_BOOT_ID]: OTHER_BOOT_ID });
    expect(res.status).toBe(409);
    expect(res.code).toBe("boot_id_mismatch");
    expect(res.head.startsWith("HTTP/1.1 409 Conflict\r\n")).toBe(true);
    res.sock.destroy();
  });

  test("a revoked session id is answered 410 revoked via the tombstone", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_revoked" }));
    expect(ctx.ingress.revokeSession("bs_revoked", "test revoke")).toBe(true);
    const res = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_revoked" });
    expect(res.status).toBe(410);
    expect(res.code).toBe("revoked");
    expect(res.head.startsWith("HTTP/1.1 410 Gone\r\n")).toBe(true);
    res.sock.destroy();
  });

  test("a grant past its expiry is answered 410 grant_expired", async () => {
    const expiresAt = Date.now() + 60_000;
    ctx.ingress.registerSession(
      sessionConfig({ sessionId: "bs_grant_expired", grantExpiresAt: expiresAt }),
    );
    const sock = await dial(ctx.port);
    const reader = new SockReader(sock);
    try {
      // Jump the clock past the grant expiry. The revoke timer runs on the
      // real timeline (setTimeout is not affected by setSystemTime), so the
      // session is still registered and the phase-1 expiry check answers.
      setSystemTime(new Date(expiresAt + 1_000));
      const res = await readPhase1Response(
        sock,
        reader,
        readyRequest({
          headers: {
            [EGRESS_HEADER_SESSION_ID]: "bs_grant_expired",
            [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(expiresAt),
          },
        }),
      );
      expect(res.status).toBe(410);
      expect(res.code).toBe("grant_expired");
    } finally {
      setSystemTime();
      sock.destroy();
    }
  });

  test("malformed grant headers are answered 400 bad_request", async () => {
    // Token not 64-hex: fails DTO validation.
    const badToken = await readyPhase1(ctx.port, { Authorization: "Bearer xyz" });
    expect(badToken.status).toBe(400);
    expect(badToken.code).toBe("bad_request");
    badToken.sock.destroy();
    // Missing session id header.
    const missing = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: null });
    expect(missing.status).toBe(400);
    expect(missing.code).toBe("bad_request");
    missing.sock.destroy();
  });

  test("a duplicated grant header is answered 400 bad_request (fail closed)", async () => {
    // A duplicated header is ambiguous: node:http surfaces it as a string[]
    // (rejected by the DTO's @IsString) or joined with ", " (rejected by the
    // id-shape @Matches) — either way parseReadyHeaders fails closed with no
    // manual typeof loop. Raw request text because the helper map cannot
    // express a duplicate key.
    const raw =
      `POST ${EGRESS_READY_PATH} HTTP/1.1\r\n` +
      "Host: ingress.test\r\n" +
      "Connection: Upgrade\r\n" +
      `Upgrade: ${EGRESS_UPGRADE_TOKEN}\r\n` +
      `Authorization: Bearer ${TOKEN}\r\n` +
      `${EGRESS_HEADER_SESSION_ID}: ${SESSION_ID}\r\n` +
      `${EGRESS_HEADER_SESSION_ID}: other-session\r\n` +
      `${EGRESS_HEADER_EXCLAVE_ID}: ${EXCLAVE_ID}\r\n` +
      `${EGRESS_HEADER_HUB_BOOT_ID}: ${HUB_BOOT_ID}\r\n` +
      `${EGRESS_HEADER_GRANT_EXPIRES_AT}: ${GRANT_EXPIRES_AT}\r\n` +
      "\r\n";
    const res = await phase1(ctx.port, raw);
    expect(res.status).toBe(400);
    expect(res.code).toBe("bad_request");
    res.sock.destroy();
  });

  test("a Content-Length body framing is rejected 400 bad_request", async () => {
    const res = await phase1(ctx.port, readyRequest({ headers: { "Content-Length": "5" } }));
    expect(res.status).toBe(400);
    expect(res.code).toBe("bad_request");
    res.sock.destroy();
  });

  test("a Transfer-Encoding body framing is rejected 400 bad_request", async () => {
    const res = await phase1(
      ctx.port,
      readyRequest({ headers: { "Transfer-Encoding": "chunked" } }),
    );
    expect(res.status).toBe(400);
    expect(res.code).toBe("bad_request");
    res.sock.destroy();
  });

  test("pipelined bytes after the phase-1 headers are rejected 400 bad_request", async () => {
    const res = await phase1(ctx.port, readyRequest({ trail: "PIPELINED-BYTES" }));
    expect(res.status).toBe(400);
    expect(res.code).toBe("bad_request");
    res.sock.destroy();
  });

  test("a wrong method is rejected 400 bad_request", async () => {
    const res = await phase1(ctx.port, readyRequest({ method: "GET" }));
    expect(res.status).toBe(400);
    expect(res.code).toBe("bad_request");
    res.sock.destroy();
  });

  test("a wrong path is rejected 400 bad_request", async () => {
    const res = await phase1(ctx.port, readyRequest({ path: "/egress/wrong" }));
    expect(res.status).toBe(400);
    expect(res.code).toBe("bad_request");
    res.sock.destroy();
  });

  test("a non-upgrade request is rejected 400 bad_request", async () => {
    const res = await phase1(ctx.port, "GET /egress/ready HTTP/1.1\r\nHost: ingress.test\r\n\r\n");
    expect(res.status).toBe(400);
    expect(res.code).toBe("bad_request");
    expect(res.head.startsWith("HTTP/1.1 400 Bad Request\r\n")).toBe(true);
    res.sock.destroy();
  });

  test("oversized phase-1 headers are destroyed without an answer (maxHeaderSize)", async () => {
    const sock = await dial(ctx.port);
    const reader = new SockReader(sock);
    sock.write(readyRequest({ headers: { "x-filler": "a".repeat(PHASE1_MAX_HEADER_BYTES) } }));
    await waitClose(sock);
    // Fail closed: no HTTP answer at all, nothing parked.
    expect(reader.bufferedBytes).toBe(0);
    expect(ctx.ingress.readyCount(SESSION_ID)).toBe(0);
  });

  test("pool_full: a READY POST beyond the session cap is answered 429", async () => {
    const ing = makeIngress({ maxReadyPerSession: 1 });
    const port = await ing.start();
    try {
      ing.registerSession(sessionConfig({ sessionId: "bs_capped" }));
      const first = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_capped" });
      expect(first.status).toBe(101);
      expect(ing.readyCount("bs_capped")).toBe(1);

      const second = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_capped" });
      expect(second.status).toBe(429);
      expect(second.code).toBe("pool_full");
      expect(second.head.startsWith("HTTP/1.1 429 Too Many Requests\r\n")).toBe(true);
      second.sock.destroy();

      // Once a slot frees up, a new READY is accepted again.
      first.sock.destroy();
      await waitFor(() => ing.readyCount("bs_capped") === 0, "pool slot frees");
      const third = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_capped" });
      expect(third.status).toBe(101);
      third.sock.destroy();
    } finally {
      await ing.stop();
    }
  });
});

describe.skipIf(!hasOpenssl)("fail-closed connection caps and timeouts", () => {
  test("pre-TLS raw connections are capped globally (excess destroyed)", async () => {
    const ing = makeIngress({ maxPreTlsConnsGlobal: 2, tlsHandshakeTimeoutMs: 10_000 });
    const port = await ing.start();
    try {
      const first = rawConnect(port);
      await waitFor(() => ing.preTlsCount === 1, "preTlsCount 1");
      const second = rawConnect(port);
      await waitFor(() => ing.preTlsCount === 2, "preTlsCount 2");

      const third = rawConnect(port);
      // Over the cap: destroyed immediately, never counted.
      await waitClose(third);
      expect(ing.preTlsCount).toBe(2);

      first.destroy();
      second.destroy();
      await waitFor(() => ing.preTlsCount === 0, "preTlsCount back to 0");
    } finally {
      await ing.stop();
    }
  }, 10_000);

  test("a raw connection that never handshakes is destroyed at the TLS timeout", async () => {
    const ing = makeIngress({ tlsHandshakeTimeoutMs: 300 });
    const port = await ing.start();
    try {
      const raw = rawConnect(port);
      await waitFor(() => ing.preTlsCount === 1, "preTlsCount 1");
      await waitClose(raw);
      await waitFor(() => ing.preTlsCount === 0, "preTlsCount back to 0");
    } finally {
      await ing.stop();
    }
  }, 10_000);

  test("post-handshake pre-auth connections are capped globally", async () => {
    const ing = makeIngress({ maxPreAuthConnsGlobal: 1, phase1HeadersTimeoutMs: 10_000 });
    const port = await ing.start();
    try {
      const first = await dial(port); // holds the only pre-auth slot (no phase 1)
      await waitFor(() => ing.preAuthCount === 1, "preAuthCount 1");

      const second = await dial(port);
      // Over the cap: destroyed right after the handshake; the first stays.
      await waitClose(second);
      expect(first.destroyed).toBe(false);
      expect(ing.preAuthCount).toBe(1);

      first.destroy();
      await waitFor(() => ing.preAuthCount === 0, "preAuthCount back to 0");
    } finally {
      await ing.stop();
    }
  }, 10_000);

  test("a slowloris socket (no phase-1 headers) is destroyed at the header timeout", async () => {
    const ing = makeIngress({ phase1HeadersTimeoutMs: 300 });
    const port = await ing.start();
    try {
      const sock = await dial(port);
      await waitFor(() => ing.preAuthCount === 1, "preAuthCount 1");
      // TLS is up but no phase-1 headers ever arrive.
      await waitClose(sock);
      await waitFor(() => ing.preAuthCount === 0, "preAuthCount back to 0");
    } finally {
      await ing.stop();
    }
  }, 10_000);

  test("a TLS handshake moves a connection from the pre-TLS count to the pre-auth count", async () => {
    const ing = makeIngress({ phase1HeadersTimeoutMs: 10_000 });
    const port = await ing.start();
    try {
      // Hold one raw connection pre-TLS (no handshake bytes are sent).
      const held = rawConnect(port);
      await waitFor(() => ing.preTlsCount === 1, "preTlsCount 1");
      expect(ing.preAuthCount).toBe(0);

      // A second connection completes the handshake: it leaves the pre-TLS
      // count and enters the pre-auth count; the held raw connection stays.
      const sock = await dial(port);
      await waitFor(
        () => ing.preTlsCount === 1 && ing.preAuthCount === 1,
        "one pre-TLS + one pre-auth",
      );

      // Phase-1 auth moves the dialed connection out of pre-auth (READY pool).
      ing.registerSession(sessionConfig({ sessionId: "bs_tls_transition" }));
      const reader = new SockReader(sock);
      const res = await readPhase1Response(
        sock,
        reader,
        readyRequest({ headers: { [EGRESS_HEADER_SESSION_ID]: "bs_tls_transition" } }),
      );
      expect(res.status).toBe(101);
      await waitFor(() => ing.preAuthCount === 0, "preAuthCount 0 after READY auth");
      expect(ing.preTlsCount).toBe(1);

      // Closing both sockets leaves every derived count at 0.
      sock.destroy();
      held.destroy();
      await waitFor(
        () => ing.preTlsCount === 0 && ing.preAuthCount === 0,
        "all counts 0 after close",
      );
    } finally {
      await ing.stop();
    }
  }, 10_000);

  test("a raw socket closed during the TLS handshake releases its pre-TLS slot exactly once", async () => {
    const ing = makeIngress({ maxPreTlsConnsGlobal: 1, tlsHandshakeTimeoutMs: 10_000 });
    const port = await ing.start();
    try {
      // The client connects, sends a partial TLS record and destroys
      // mid-handshake: the server-side book is still in the pre-TLS phase.
      const first = rawConnect(port);
      await waitFor(() => ing.preTlsCount === 1, "preTlsCount 1");
      first.write(Buffer.from([0x16, 0x03, 0x01, 0x00, 0x2f]));
      first.destroy();
      await waitFor(() => ing.preTlsCount === 0, "preTlsCount back to 0");
      expect(ing.preAuthCount).toBe(0);

      // The slot was released exactly once (no double-decrement, no stuck
      // count): under a cap of 1 a new raw connection is accepted again...
      const second = rawConnect(port);
      await waitFor(() => ing.preTlsCount === 1, "pre-TLS slot reusable");
      // ...and a third is still refused while the second holds the slot.
      const third = rawConnect(port);
      await waitClose(third);
      expect(ing.preTlsCount).toBe(1);
      second.destroy();
      await waitFor(() => ing.preTlsCount === 0, "preTlsCount 0 again");
    } finally {
      await ing.stop();
    }
  }, 10_000);
});

describe.skipIf(!hasOpenssl)("phase 2: CONNECT negotiation", () => {
  test("openStream claims a parked socket, negotiates CONNECT and pipes raw bytes", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_flow" }));
    const ex = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_flow" });
    expect(ex.status).toBe(101);
    expect(ctx.ingress.readyCount("bs_flow")).toBe(1);

    const openPromise = ctx.ingress.openStream("bs_flow", "example.com", 443);
    const connectHead = (await ex.reader.readUntil("\r\n\r\n")).toString("latin1");
    expect(connectHead.startsWith("CONNECT example.com:443 HTTP/1.1\r\n")).toBe(true);
    expect(connectHead.toLowerCase()).toContain("host: example.com:443");

    // 200 + data-phase bytes coalesced in ONE write (head-buffer preservation).
    ex.sock.write(connect200("from-exclave"));

    const stream = await openPromise;
    // The ingress hands the socket over paused (head bytes pushed back);
    // resume it before reading the data phase.
    stream.resume();
    const streamReader = new SockReader(stream);
    const received = await streamReader.readBytes("from-exclave".length);
    expect(received.toString("latin1")).toBe("from-exclave");

    // Raw pipe back: navigator -> exclave.
    stream.write("from-navigator");
    const echoed = await ex.reader.readBytes("from-navigator".length);
    expect(echoed.toString("latin1")).toBe("from-navigator");

    expect(ctx.ingress.activeCount("bs_flow")).toBe(1);
    expect(ctx.ingress.readyCount("bs_flow")).toBe(0);
    stream.destroy();
    ex.sock.destroy();
  });

  test("the CONNECT authority brackets IPv6 literals", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_v6" }));
    const ex = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_v6" });
    expect(ex.status).toBe(101);

    const openPromise = ctx.ingress.openStream("bs_v6", "::1", 443);
    const connectHead = (await ex.reader.readUntil("\r\n\r\n")).toString("latin1");
    expect(connectHead.startsWith("CONNECT [::1]:443 HTTP/1.1\r\n")).toBe(true);
    ex.sock.write(connectError(403, "policy_denied"));

    const err = await captureErr(openPromise);
    expect(err).toBeInstanceOf(EgressOpenError);
    expect((err as EgressOpenError).code).toBe("policy_denied");
    ex.sock.destroy();
  });

  // F04: the navigator ingress itself never parses the grant's ingressHost
  // (it IS the ingress) — but every host shape the shared grant DTO accepts
  // must be expressible on the CONNECT authority wire this ingress sends
  // (formatConnectAuthority at egress-ingress.ts) and parses back
  // (parseConnectAuthority, the exclave side). These cases pin that
  // cross-boundary host contract navigator-side.
  test("F04: every grant-accepted host shape round-trips through the CONNECT authority wire", () => {
    for (const host of [
      "navigator.example",
      "my_host-example.com",
      "127.0.0.1",
      "2001:4860:4860::8888",
      "::1",
      "::ffff:8.8.8.8",
    ]) {
      expect(isIngressHost(host)).toBe(true);
      expect(parseConnectAuthority(formatConnectAuthority(host, 9444))).toEqual({
        host,
        port: 9444,
      });
    }
  });

  test("F04: rejected host shapes stay rejected at the grant boundary", () => {
    for (const host of [
      "",
      "a..b",
      ".example.com",
      "example.com.",
      "exa mple.com",
      "evil\r\nhost",
      "host\u0000",
      "[::1]",
      "[2001:4860::8888]",
      "2001:4860:::8888",
      "fe80::1%eth0",
      "host:9444",
      "x".repeat(254),
    ]) {
      expect(isIngressHost(host)).toBe(false);
    }
  });

  test("an exclave error status maps to EgressOpenError (code + http status)", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_denied" }));
    const ex = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_denied" });
    expect(ex.status).toBe(101);

    const openPromise = ctx.ingress.openStream("bs_denied", "evil.example", 443);
    const connectHead = (await ex.reader.readUntil("\r\n\r\n")).toString("latin1");
    expect(connectHead.startsWith("CONNECT evil.example:443 HTTP/1.1\r\n")).toBe(true);
    ex.sock.write(connectError(403, "policy_denied"));

    const err = await captureErr(openPromise);
    expect(err).toBeInstanceOf(EgressOpenError);
    const openErr = err as EgressOpenError;
    expect(openErr.code).toBe("policy_denied");
    expect(openErr.httpStatus).toBe(403);
    ex.sock.destroy();
  });

  test("a READY socket killed while parked leaves the pool; openStream uses the next", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_parked_kill" }));
    const first = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_parked_kill" });
    const second = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_parked_kill" });
    expect(first.status).toBe(101);
    expect(second.status).toBe(101);
    expect(ctx.ingress.readyCount("bs_parked_kill")).toBe(2);

    // NAT kill while parked: the pool must drop the dead socket.
    first.sock.destroy();
    await waitFor(
      () => ctx.ingress.readyCount("bs_parked_kill") === 1,
      "dead READY leaves the pool",
    );

    const openPromise = ctx.ingress.openStream("bs_parked_kill", "example.com", 443);
    const connectHead = (await second.reader.readUntil("\r\n\r\n")).toString("latin1");
    expect(connectHead.startsWith("CONNECT example.com:443 HTTP/1.1\r\n")).toBe(true);
    second.sock.write(connect200());
    const stream = await openPromise;
    expect(stream.destroyed).toBe(false);
    stream.destroy();
    second.sock.destroy();
  });

  test("a READY socket that dies during CONNECT is retried on the next one", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_stale" }));
    // Park the stale socket first (FIFO claim order), then the fresh one.
    const stale = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_stale" });
    const fresh = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_stale" });
    expect(stale.status).toBe(101);
    expect(fresh.status).toBe(101);
    expect(ctx.ingress.readyCount("bs_stale")).toBe(2);

    // The stale socket dies the moment the CONNECT arrives (NAT kill mid
    // negotiation) — the claim must retry on the next READY connection.
    const staleDone = stale.reader.readUntil("\r\n\r\n").then(() => stale.sock.destroy());

    const openPromise = ctx.ingress.openStream("bs_stale", "example.com", 443);
    const freshHead = (await fresh.reader.readUntil("\r\n\r\n")).toString("latin1");
    expect(freshHead.startsWith("CONNECT example.com:443 HTTP/1.1\r\n")).toBe(true);
    fresh.sock.write(connect200());

    const stream = await openPromise;
    expect(stream.destroyed).toBe(false);
    await staleDone;
    stream.destroy();
    fresh.sock.destroy();
    stale.sock.destroy();
  });

  test("stale retries are bounded by MAX_STALE_RETRIES", async () => {
    expect(MAX_STALE_RETRIES).toBe(2);
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_allstale" }));
    const socks: Phase1Result[] = [];
    for (let i = 0; i < MAX_STALE_RETRIES + 1; i++) {
      const ex = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_allstale" });
      expect(ex.status).toBe(101);
      // Every parked socket dies the moment its CONNECT arrives.
      void ex.reader.readUntil("\r\n\r\n").then(() => ex.sock.destroy());
      socks.push(ex);
    }
    const err = await captureErr(ctx.ingress.openStream("bs_allstale", "example.com", 443));
    // Exhaustion is a structured EgressOpenError, so connect-proxy maps it
    // to the documented browser-facing 503 instead of the codeless 502
    // fallback (A06).
    expect(err).toBeInstanceOf(EgressOpenError);
    const openErr = err as EgressOpenError;
    expect(openErr.code).toBe("stale_conn");
    expect(openErr.httpStatus).toBe(EGRESS_OPEN_STATUS_NO_READY);
    expect((err as Error).message).toContain("tunnel connection closed");
    for (const ex of socks) ex.sock.destroy();
  });

  test("openStream with an empty pool fails with timeout 504 within the open timeout", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_empty" }));
    const err = await captureErr(ctx.ingress.openStream("bs_empty", "example.com", 443));
    expect(err).toBeInstanceOf(EgressOpenError);
    const openErr = err as EgressOpenError;
    expect(openErr.code).toBe("timeout");
    expect(openErr.httpStatus).toBe(EGRESS_OPEN_STATUS_TIMEOUT);
  }, 10_000);

  test("openStream on an unknown session rejects revoked 410", async () => {
    const err = await captureErr(ctx.ingress.openStream("bs_never_registered", "example.com", 443));
    expect(err).toBeInstanceOf(EgressOpenError);
    const openErr = err as EgressOpenError;
    expect(openErr.code).toBe("revoked");
    expect(openErr.httpStatus).toBe(EGRESS_READY_ERROR_STATUS.revoked);
  });

  test("openStream refuses an expired claim even with a parked READY socket", async () => {
    const expiresAt = Date.now() + 60_000;
    ctx.ingress.registerSession(
      sessionConfig({ sessionId: "bs_expired_claim", grantExpiresAt: expiresAt }),
    );
    const ex = await readyPhase1(ctx.port, {
      [EGRESS_HEADER_SESSION_ID]: "bs_expired_claim",
      [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(expiresAt),
    });
    expect(ex.status).toBe(101);
    try {
      // Clock jump past the grant expiry; the revoke timer runs on the real
      // timeline, so openStream's own expiry check must refuse the claim.
      setSystemTime(new Date(expiresAt + 1_000));
      const err = await captureErr(ctx.ingress.openStream("bs_expired_claim", "example.com", 443));
      expect(err).toBeInstanceOf(EgressOpenError);
      const openErr = err as EgressOpenError;
      expect(openErr.code).toBe("grant_expired");
      expect(openErr.httpStatus).toBe(EGRESS_READY_ERROR_STATUS.grant_expired);
    } finally {
      setSystemTime();
    }
    // The parked socket was never claimed.
    expect(ctx.ingress.readyCount("bs_expired_claim")).toBe(1);
    ex.sock.destroy();
  });

  test("openStream abort during the READY wait rejects aborted 499", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_abort" }));
    const controller = new AbortController();
    const openPromise = ctx.ingress.openStream("bs_abort", "example.com", 443, controller.signal);
    setTimeout(() => controller.abort(), 50);
    const err = await captureErr(openPromise);
    expect(err).toBeInstanceOf(EgressOpenError);
    const openErr = err as EgressOpenError;
    expect(openErr.code).toBe("aborted");
    expect(openErr.httpStatus).toBe(499);
  });

  test("openStream abort during CONNECT negotiation rejects aborted 499", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_abort_negotiate" }));
    const ex = await readyPhase1(ctx.port, {
      [EGRESS_HEADER_SESSION_ID]: "bs_abort_negotiate",
    });
    expect(ex.status).toBe(101);

    const controller = new AbortController();
    const openPromise = ctx.ingress.openStream(
      "bs_abort_negotiate",
      "example.com",
      443,
      controller.signal,
    );
    // The exclave receives the CONNECT but never answers.
    await ex.reader.readUntil("\r\n\r\n");
    controller.abort();

    const err = await captureErr(openPromise);
    expect(err).toBeInstanceOf(EgressOpenError);
    const openErr = err as EgressOpenError;
    expect(openErr.code).toBe("aborted");
    expect(openErr.httpStatus).toBe(499);
    // The ingress destroyed the claimed socket.
    await waitClose(ex.sock);
    ex.sock.destroy();
  });

  test("the active-stream cap rejects further claims with active_stream_cap 503", async () => {
    const ing = makeIngress({ maxActiveStreamsPerSession: 1 });
    const port = await ing.start();
    try {
      ing.registerSession(sessionConfig({ sessionId: "bs_activecap" }));
      const first = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_activecap" });
      const second = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_activecap" });
      expect(first.status).toBe(101);
      expect(second.status).toBe(101);

      const open1 = ing.openStream("bs_activecap", "example.com", 443);
      await first.reader.readUntil("\r\n\r\n");
      first.sock.write(connect200());
      const stream1 = await open1;
      expect(ing.activeCount("bs_activecap")).toBe(1);

      // At the cap, openStream rejects BEFORE claiming a READY socket: no
      // CONNECT is negotiated and nothing is added to pendingStreams.
      const err = await captureErr(ing.openStream("bs_activecap", "example.com", 443));
      expect(err).toBeInstanceOf(EgressOpenError);
      const openErr = err as EgressOpenError;
      expect(openErr.code).toBe("active_stream_cap");
      expect(openErr.httpStatus).toBe(EGRESS_OPEN_STATUS_NO_READY);
      expect(ing.pendingCount("bs_activecap")).toBe(0);

      // The rejected claim left the second READY socket parked: once the
      // active stream closes, a new open claims that same socket.
      stream1.destroy();
      await waitFor(() => ing.activeCount("bs_activecap") === 0, "active stream close");
      const open3 = ing.openStream("bs_activecap", "example.com", 443);
      await second.reader.readUntil("\r\n\r\n");
      second.sock.write(connect200());
      const stream3 = await open3;
      expect(ing.activeCount("bs_activecap")).toBe(1);

      stream3.destroy();
      first.sock.destroy();
      second.sock.destroy();
    } finally {
      await ing.stop();
    }
  });
});

describe.skipIf(!hasOpenssl)("session lifecycle: revoke, expiry, boot ids, stop", () => {
  test("revokeSession kills the READY pool + active streams and tombstones the id", async () => {
    ctx.ingress.registerSession(sessionConfig({ sessionId: "bs_revoke" }));
    const ex1 = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_revoke" });
    const ex2 = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_revoke" });
    expect(ex1.status).toBe(101);
    expect(ex2.status).toBe(101);
    expect(ctx.ingress.readyCount("bs_revoke")).toBe(2);

    // Activate one stream (FIFO: the first parked socket is claimed).
    const openPromise = ctx.ingress.openStream("bs_revoke", "example.com", 443);
    await ex1.reader.readUntil("\r\n\r\n");
    ex1.sock.write(connect200());
    const stream = await openPromise;
    expect(ctx.ingress.activeCount("bs_revoke")).toBe(1);
    expect(ctx.ingress.readyCount("bs_revoke")).toBe(1);

    const streamClosed = waitClose(stream);
    const ex1Closed = waitClose(ex1.sock);
    const ex2Closed = waitClose(ex2.sock);
    expect(ctx.ingress.revokeSession("bs_revoke", "test")).toBe(true);
    await streamClosed;
    await ex1Closed;
    await ex2Closed;
    expect(ctx.ingress.readyCount("bs_revoke")).toBe(0);
    expect(ctx.ingress.activeCount("bs_revoke")).toBe(0);

    // Tombstone: a re-READY of the revoked id is 410 revoked, not 401.
    const again = await readyPhase1(ctx.port, { [EGRESS_HEADER_SESSION_ID]: "bs_revoke" });
    expect(again.status).toBe(410);
    expect(again.code).toBe("revoked");
    again.sock.destroy();

    // Tombstone on the CONNECT side too: openStream on the revoked id
    // refuses revoked 410 — no resurrection through either phase.
    const connectErr = await captureErr(ctx.ingress.openStream("bs_revoke", "example.com", 443));
    expect(connectErr).toBeInstanceOf(EgressOpenError);
    const connectOpenErr = connectErr as EgressOpenError;
    expect(connectOpenErr.code).toBe("revoked");
    expect(connectOpenErr.httpStatus).toBe(EGRESS_READY_ERROR_STATUS.revoked);

    // Idempotent: revoking a removed or unknown session is a no-op.
    expect(ctx.ingress.revokeSession("bs_revoke", "again")).toBe(false);
    expect(ctx.ingress.revokeSession("bs_never", "test")).toBe(false);
  });

  test("the grant expiry timer revokes the session at grantExpiresAt", async () => {
    const expiresAt = Date.now() + 800;
    ctx.ingress.registerSession(
      sessionConfig({ sessionId: "bs_expiring", grantExpiresAt: expiresAt }),
    );
    const ex = await readyPhase1(ctx.port, {
      [EGRESS_HEADER_SESSION_ID]: "bs_expiring",
      [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(expiresAt),
    });
    expect(ex.status).toBe(101);
    expect(ctx.ingress.readyCount("bs_expiring")).toBe(1);

    // At expiry the whole session (pool + streams) is revoked and tombstoned.
    await waitClose(ex.sock);
    expect(ctx.ingress.readyCount("bs_expiring")).toBe(0);

    const again = await readyPhase1(ctx.port, {
      [EGRESS_HEADER_SESSION_ID]: "bs_expiring",
      [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(expiresAt),
    });
    expect(again.status).toBe(410);
    expect(again.code).toBe("revoked");
    again.sock.destroy();
  }, 10_000);

  test("revokeStaleSessions revokes differing-boot sessions and spares same-boot ones", async () => {
    const ing = makeIngress();
    const port = await ing.start();
    try {
      ing.registerSession(sessionConfig({ sessionId: "bs_boot_a1", hubBootId: HUB_BOOT_ID }));
      ing.registerSession(sessionConfig({ sessionId: "bs_boot_a2", hubBootId: HUB_BOOT_ID }));
      expect(ing.trackedSessionCount).toBe(2);

      // Same boot id: nothing is stale.
      expect(ing.revokeStaleSessions(HUB_BOOT_ID)).toBe(0);
      expect(ing.trackedSessionCount).toBe(2);

      // A different boot id: every live session belongs to the older boot.
      expect(ing.revokeStaleSessions(OTHER_BOOT_ID)).toBe(2);
      expect(ing.trackedSessionCount).toBe(0);

      const res = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_boot_a1" });
      expect(res.status).toBe(410);
      expect(res.code).toBe("revoked");
      res.sock.destroy();
    } finally {
      await ing.stop();
    }
  });

  test("registerSession with a different hubBootId revokes older-boot sessions", async () => {
    const ing = makeIngress();
    const port = await ing.start();
    try {
      ing.registerSession(sessionConfig({ sessionId: "bs_boot_old", hubBootId: HUB_BOOT_ID }));
      const before = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_boot_old" });
      expect(before.status).toBe(101);
      before.sock.destroy();

      // Hub restarted: a registration under the new boot id revokes the old.
      ing.registerSession(sessionConfig({ sessionId: "bs_boot_new", hubBootId: OTHER_BOOT_ID }));
      expect(ing.trackedSessionCount).toBe(1);

      const stale = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_boot_old" });
      expect(stale.status).toBe(410);
      expect(stale.code).toBe("revoked");
      stale.sock.destroy();

      const fresh = await readyPhase1(port, {
        [EGRESS_HEADER_SESSION_ID]: "bs_boot_new",
        [EGRESS_HEADER_HUB_BOOT_ID]: OTHER_BOOT_ID,
      });
      expect(fresh.status).toBe(101);
      fresh.sock.destroy();
    } finally {
      await ing.stop();
    }
  });

  test("stop() destroys every connection and releases the port", async () => {
    const ing = makeIngress();
    const port = await ing.start();
    ing.registerSession(sessionConfig({ sessionId: "bs_stop" }));
    const ex1 = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_stop" });
    const ex2 = await readyPhase1(port, { [EGRESS_HEADER_SESSION_ID]: "bs_stop" });
    expect(ex1.status).toBe(101);
    expect(ex2.status).toBe(101);

    const openPromise = ing.openStream("bs_stop", "example.com", 443);
    await ex1.reader.readUntil("\r\n\r\n");
    ex1.sock.write(connect200());
    const stream = await openPromise;

    // A post-handshake pre-auth connection (no phase 1) belongs to no session.
    const preAuth = await dial(port);
    await waitFor(() => ing.preAuthCount === 1, "preAuthCount 1");

    const closers = [
      waitClose(ex1.sock),
      waitClose(ex2.sock),
      waitClose(stream),
      waitClose(preAuth),
    ];
    await ing.stop();
    await Promise.all(closers);

    expect(ing.readyCount("bs_stop")).toBe(0);
    expect(ing.activeCount("bs_stop")).toBe(0);
    expect(ing.trackedSessionCount).toBe(0);
    await waitFor(() => ing.preAuthCount === 0, "preAuthCount 0 after stop");

    // The listening port is released: new connections are refused.
    const refused = await new Promise<boolean>((resolve) => {
      const sock = net.connect({ host: "127.0.0.1", port });
      sock.once("connect", () => {
        sock.destroy();
        resolve(false);
      });
      sock.once("error", () => resolve(true));
    });
    expect(refused).toBe(true);
  }, 10_000);
});

describe("grant expiry timer: long-TTL chunked re-arm", () => {
  test("a TTL past MAX_TIMER_DELAY_MS re-arms in capped chunks and revokes at expiry", () => {
    // setSystemTime mocks Date.now() but not setTimeout, so the chunked
    // re-arm is driven by patching setTimeout/clearTimeout for the duration
    // of this synchronous test: every scheduled chunk is captured and fired
    // manually against the (mockable) clock.
    interface ScheduledChunk {
      delay: number;
      fire: () => void;
      cleared: boolean;
      unref: () => void;
    }
    const chunks: ScheduledChunk[] = [];
    const realSetTimeout = globalThis.setTimeout;
    const realClearTimeout = globalThis.clearTimeout;
    globalThis.setTimeout = ((cb: () => void, delay?: number) => {
      const chunk: ScheduledChunk = {
        delay: delay ?? 0,
        fire: cb,
        cleared: false,
        unref: () => {},
      };
      chunks.push(chunk);
      return chunk as unknown as ReturnType<typeof setTimeout>;
    }) as typeof setTimeout;
    globalThis.clearTimeout = ((handle: unknown) => {
      (handle as ScheduledChunk).cleared = true;
    }) as typeof clearTimeout;
    try {
      const pool = new IngressSessionPool({
        revokedTombstoneMs: 60_000,
        artifacts: null,
        log: () => {},
      });
      const grantExpiresAt = Date.now() + 2 * MAX_TIMER_DELAY_MS + 60_000;
      pool.registerSession(sessionConfig({ sessionId: "bs_long_ttl", grantExpiresAt }));

      // The remaining TTL exceeds the setTimeout 2^31-1 ms overflow cap, so
      // the first arm schedules at most MAX_TIMER_DELAY_MS ahead.
      expect(chunks.length).toBe(1);
      expect(chunks[0]?.delay).toBe(MAX_TIMER_DELAY_MS);

      // The chunk fires (driven manually, clock unchanged): the re-arm
      // re-checks the remaining time and schedules the next capped chunk —
      // the session is NOT revoked early.
      chunks[0]?.fire();
      expect(chunks.length).toBe(2);
      expect(chunks[1]?.delay).toBe(MAX_TIMER_DELAY_MS);
      expect(pool.getSession("bs_long_ttl")).toBeDefined();

      // Clock jumped past the grant expiry: the next chunk fire re-checks,
      // finds no time remaining and revokes (removal + tombstone).
      setSystemTime(new Date(grantExpiresAt + 1_000));
      chunks[1]?.fire();
      expect(pool.getSession("bs_long_ttl")).toBeUndefined();
      const auth = pool.authenticateGrant({
        sessionId: "bs_long_ttl",
        exclaveId: EXCLAVE_ID,
        hubBootId: HUB_BOOT_ID,
        grantExpiresAt,
        token: TOKEN,
      });
      expect(auth).toEqual({ ok: false, code: "revoked" });
    } finally {
      globalThis.setTimeout = realSetTimeout;
      globalThis.clearTimeout = realClearTimeout;
      setSystemTime();
    }
  });
});

describe("IngressConnRegistry (canonical iterable connection books)", () => {
  test("derives the pre-TLS/pre-auth counts by iterating the canonical book set", () => {
    const registry = new IngressConnRegistry();
    const bookA = registry.trackRaw(new net.Socket());
    const bookB = registry.trackRaw(new net.Socket());
    expect(registry.preTlsCount).toBe(2);
    expect(registry.preAuthCount).toBe(0);

    registry.transition(bookA, "pre-auth");
    expect(registry.preTlsCount).toBe(1);
    expect(registry.preAuthCount).toBe(1);

    registry.transition(bookA, "ready");
    registry.transition(bookB, "stream");
    expect(registry.preTlsCount).toBe(0);
    expect(registry.preAuthCount).toBe(0);
    expect(registry.size).toBe(2);
  });

  test("maps the raw and wrapped TLS sockets to the same book and finishes on the last release", () => {
    const registry = new IngressConnRegistry();
    const raw = new net.Socket();
    const wrapped = new net.Socket();
    const book = registry.trackRaw(raw);
    registry.attachTls(book, wrapped);
    expect(registry.lookup(raw)).toBe(book);
    expect(registry.lookup(wrapped)).toBe(book);

    registry.releaseSocket(raw);
    // One socket still live: the book stays canonical and counted.
    expect(registry.preTlsCount).toBe(1);
    expect(registry.lookup(wrapped)).toBe(book);

    registry.releaseSocket(wrapped);
    expect(registry.preTlsCount).toBe(0);
    expect(registry.lookup(wrapped)).toBeUndefined();
    expect(registry.size).toBe(0);

    // Idempotent: repeated releases/finishes are no-ops (no double decrement).
    registry.releaseSocket(raw);
    registry.releaseSocket(wrapped);
    registry.finishBook(book);
    expect(registry.preTlsCount).toBe(0);
    expect(registry.size).toBe(0);
  });

  test("finishBook clears the phase-1 timer and drops the book from the counts", async () => {
    const registry = new IngressConnRegistry();
    const book = registry.trackRaw(new net.Socket());
    registry.transition(book, "pre-auth");
    let fired = false;
    book.phase1Timer = setTimeout(() => {
      fired = true;
    }, 10);
    registry.finishBook(book);
    expect(book.phase1Timer).toBeNull();
    expect(registry.preAuthCount).toBe(0);
    // The cleared timer never fires.
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(fired).toBe(false);
  });

  test("destroyAll destroys every live socket (the stop() allConns cleanup)", () => {
    const registry = new IngressConnRegistry();
    const rawA = new net.Socket();
    const rawB = new net.Socket();
    const wrappedB = new net.Socket();
    registry.trackRaw(rawA);
    const bookB = registry.trackRaw(rawB);
    registry.attachTls(bookB, wrappedB);
    registry.destroyAll();
    expect(rawA.destroyed).toBe(true);
    expect(rawB.destroyed).toBe(true);
    expect(wrappedB.destroyed).toBe(true);
  });
});

describe("reasonPhrase", () => {
  test("maps the rejection statuses to their standard http.STATUS_CODES phrases", () => {
    expect(reasonPhrase(400)).toBe("Bad Request");
    expect(reasonPhrase(401)).toBe("Unauthorized");
    expect(reasonPhrase(404)).toBe("Not Found");
    expect(reasonPhrase(409)).toBe("Conflict");
    expect(reasonPhrase(410)).toBe("Gone");
    expect(reasonPhrase(416)).toBe("Range Not Satisfiable");
    expect(reasonPhrase(429)).toBe("Too Many Requests");
  });

  test("a status without a standard phrase falls back to Unknown Status", () => {
    expect(reasonPhrase(999)).toBe("Unknown Status");
    expect(reasonPhrase(799)).toBe("Unknown Status");
  });
});
