/**
 * Unit tests for the media path of the navigator egress ingress
 * (navigator/src/egress-ingress.ts): header-only `GET /media/artifacts/:id`
 * over the same per-stream TLS :9444 listener, authenticated by the SAME
 * grant headers as phase 1 (EgressReadyHeadersDto, timing-safe tokenOk,
 * tombstones 410, grantExpiresAt, hubBootId — reused verbatim via
 * authenticateGrant).
 *
 * Coverage: 200 raw-byte download with the exact framing (Content-Length,
 * Content-Type, nosniff, no-store), non-GET / Transfer-Encoding / non-zero
 * Content-Length / malformed id rejections (400), bad token and unknown
 * session (401, collapsed), tombstone (410 revoked), expired grant
 * (410 grant_expired), boot-id mismatch (409), unknown artifact (404),
 * artifact bound to a different boot (404), the activeMediaStreams cap
 * (429 media_stream_cap, separate from the CONNECT cap), and revokeSession
 * destroying an in-flight download synchronously.
 *
 * Requests/responses are raw HTTP bytes on real TLS sockets (same style as
 * egress-ingress.test.ts) so the tests stay deterministic.
 */
import { afterAll, beforeAll, describe, expect, setSystemTime, test } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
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
  EGRESS_UPGRADE_TOKEN,
  MEDIA_ARTIFACTS_PATH_PREFIX,
} from "@muzzle/protocol/egress-policy";
import { ArtifactStore } from "./artifact-store";
import {
  EgressIngress,
  type EgressIngressOptions,
  type IngressSessionConfig,
} from "./egress-ingress";

const hasOpenssl = Bun.which("openssl") !== null;

const SESSION_ID = "bs_media-1";
const EXCLAVE_ID = "ex_media-1";
const TOKEN = "c".repeat(64);
const HUB_BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";
const OTHER_BOOT_ID = "999e4567-e89b-42d3-a456-426614174000";
/**
 * The exact grant expiry the session is registered with — authenticateGrant
 * requires header equality with the registered value, so tests must reuse
 * this constant in both places.
 */
const GRANT_EXPIRES_AT = Date.now() + 3_600_000;

const dir = mkdtempSync(join(tmpdir(), "muzzle-navigator-media-"));
let ingress: EgressIngress;
let port: number;
let store: ArtifactStore;

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for the media ingress tests");
  const run = (args: string[]): void => {
    const result = Bun.spawnSync({
      cmd: ["openssl", ...args],
      cwd: dir,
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
  store = new ArtifactStore({ log: () => {} });
  ingress = new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(dir, "ingress.key"),
    tlsCertPath: join(dir, "ingress.crt"),
    artifacts: store,
    openTimeoutMs: 1_000,
  });
  port = await ingress.start();
  ingress.registerSession({
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    token: TOKEN,
    grantExpiresAt: GRANT_EXPIRES_AT,
    hubBootId: HUB_BOOT_ID,
  });
});

afterAll(async () => {
  await ingress.stop();
  store.wipeAll();
  rmSync(dir, { recursive: true, force: true });
});

function makeIngress(options: Partial<EgressIngressOptions> = {}): EgressIngress {
  return new EgressIngress({
    host: "127.0.0.1",
    port: 0,
    tlsKeyPath: join(dir, "ingress.key"),
    tlsCertPath: join(dir, "ingress.crt"),
    artifacts: store,
    ...options,
  });
}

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

/** Dial the ingress TLS listener and resolve on secureConnect. */
function dial(targetPort: number): Promise<tls.TLSSocket> {
  return new Promise((resolve, reject) => {
    const sock = tls.connect({ host: "127.0.0.1", port: targetPort, rejectUnauthorized: false });
    sock.once("secureConnect", () => {
      sock.on("error", () => {});
      resolve(sock);
    });
    sock.once("error", reject);
  });
}

/** Buffered reader over a socket's data events (real-time deadlines). */
class SockReader {
  private buf = Buffer.alloc(0);
  private readonly waiters: Array<() => void> = [];

  constructor(sock: tls.TLSSocket) {
    sock.on("data", (chunk: Buffer) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      for (const wake of this.waiters.splice(0)) wake();
    });
  }

  async readUntil(marker: string, timeoutMs = 5_000): Promise<Buffer> {
    const needle = Buffer.from(marker, "latin1");
    const deadline = performance.now() + timeoutMs;
    for (;;) {
      const idx = this.buf.indexOf(needle);
      if (idx !== -1) {
        const out = this.buf.subarray(0, idx + needle.length);
        this.buf = this.buf.subarray(idx + needle.length);
        return out;
      }
      const remaining = deadline - performance.now();
      if (remaining <= 0) throw new Error(`timed out waiting for ${marker}`);
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, remaining);
        this.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  async readBytes(count: number, timeoutMs = 5_000): Promise<Buffer> {
    const deadline = performance.now() + timeoutMs;
    for (;;) {
      if (this.buf.length >= count) {
        const out = this.buf.subarray(0, count);
        this.buf = this.buf.subarray(count);
        return out;
      }
      const remaining = deadline - performance.now();
      if (remaining <= 0) throw new Error(`timed out waiting for ${count} bytes`);
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, remaining);
        this.waiters.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }
}

function waitClose(sock: tls.TLSSocket, timeoutMs = 5_000): Promise<void> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("socket did not close")), timeoutMs);
    sock.once("close", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

interface MediaRequestOverrides {
  method?: string;
  artifactId?: string;
  extraPath?: string;
  headers?: Record<string, string | null>;
  trail?: string;
  token?: string;
  sessionId?: string;
  exclaveId?: string;
  hubBootId?: string;
  grantExpiresAt?: number;
}

/** Build a raw media request text (default: a well-formed header-only GET). */
function mediaRequest(overrides: MediaRequestOverrides = {}): string {
  const artifactId = overrides.artifactId ?? "0".repeat(32);
  const extraPath = overrides.extraPath ?? "";
  const headers: Record<string, string | null> = {
    Host: "ingress.test",
    Authorization: `Bearer ${overrides.token ?? TOKEN}`,
    [EGRESS_HEADER_SESSION_ID]: overrides.sessionId ?? SESSION_ID,
    [EGRESS_HEADER_EXCLAVE_ID]: overrides.exclaveId ?? EXCLAVE_ID,
    [EGRESS_HEADER_HUB_BOOT_ID]: overrides.hubBootId ?? HUB_BOOT_ID,
    [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(overrides.grantExpiresAt ?? GRANT_EXPIRES_AT),
    Connection: "close",
    ...Object.fromEntries(Object.entries(overrides.headers ?? {}).map(([k, v]) => [k, v])),
  };
  let out = `${overrides.method ?? "GET"} ${MEDIA_ARTIFACTS_PATH_PREFIX}${artifactId}${extraPath} HTTP/1.1\r\n`;
  for (const [key, value] of Object.entries(headers)) {
    if (value !== null) out += `${key}: ${value}\r\n`;
  }
  out += "\r\n";
  if (overrides.trail !== undefined) out += overrides.trail;
  return out;
}

interface MediaResponse {
  status: number;
  headers: Record<string, string>;
  head: string;
}

/** Send one raw media request and read the response head (body not read). */
async function sendMedia(
  request: string,
  readBody = false,
): Promise<{ res: MediaResponse; reader: SockReader; sock: tls.TLSSocket; body: Buffer }> {
  const sock = await dial(port);
  const reader = new SockReader(sock);
  sock.write(request);
  const headBuf = await reader.readUntil("\r\n\r\n");
  const head = headBuf.toString("latin1");
  const lines = head.split("\r\n");
  const status = Number((lines[0] ?? "").split(" ")[1] ?? "0");
  const headers: Record<string, string> = {};
  for (const line of lines.slice(1)) {
    if (line === "") break;
    const idx = line.indexOf(":");
    if (idx !== -1) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
  }
  let body: Buffer = Buffer.alloc(0);
  if (readBody) {
    const length = Number(headers["content-length"] ?? "0");
    if (length > 0) body = await reader.readBytes(length);
  }
  return { res: { status, headers, head }, reader, sock, body };
}

/** Store one artifact for the default session binding and return its id. */
function storeArtifact(data: Buffer, overrides: Record<string, unknown> = {}): string {
  const descriptor = store.put({
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    hubBootId: HUB_BOOT_ID,
    mimeType: "image/jpeg",
    data,
    ...overrides,
  });
  return descriptor.artifactId;
}

describe("media path: header-only GET /media/artifacts/:id", () => {
  test("200 streams the raw bytes with the exact framing", async () => {
    const payload = Buffer.from("fake-jpeg-bytes-\x00\x01\x02-binary");
    const artifactId = storeArtifact(payload);
    const { res, sock, body } = await sendMedia(mediaRequest({ artifactId }), true);
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toBe("image/jpeg");
    expect(res.headers["content-length"]).toBe(String(payload.length));
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers.connection).toBe("close");
    expect(body.equals(payload)).toBe(true);
    sock.destroy();
  });

  test("a download artifact is served with Content-Disposition attachment and Range still works", async () => {
    const payload = Buffer.from("downloaded-file-bytes-0123456789");
    const artifactId = storeArtifact(payload, {
      mimeType: "application/octet-stream",
      filename: "report.pdf",
    });
    // Full GET: attachment disposition with the sanitized filename, the
    // download MIME type and nosniff — the exclave saves it under the name.
    const full = await sendMedia(mediaRequest({ artifactId }), true);
    expect(full.res.status).toBe(200);
    expect(full.res.headers["content-type"]).toBe("application/octet-stream");
    expect(full.res.headers["content-disposition"]).toBe('attachment; filename="report.pdf"');
    expect(full.res.headers["x-content-type-options"]).toBe("nosniff");
    expect(full.res.headers["content-length"]).toBe(String(payload.length));
    expect(full.body.equals(payload)).toBe(true);
    full.sock.destroy();
    // A Range request on the same artifact keeps the disposition and answers
    // 206 with the exact slice.
    const ranged = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: "bytes=0-9" } }),
      true,
    );
    expect(ranged.res.status).toBe(206);
    expect(ranged.res.headers["content-disposition"]).toBe('attachment; filename="report.pdf"');
    expect(ranged.res.headers["content-range"]).toBe(`bytes 0-9/${payload.length}`);
    expect(ranged.res.headers["content-type"]).toBe("application/octet-stream");
    expect(ranged.body.equals(payload.subarray(0, 10))).toBe(true);
    ranged.sock.destroy();
    // An artifact WITHOUT a filename (a screenshot) keeps no disposition.
    const plainId = storeArtifact(Buffer.from("plain-screenshot"));
    const plain = await sendMedia(mediaRequest({ artifactId: plainId }), true);
    expect(plain.res.status).toBe(200);
    expect(plain.res.headers["content-disposition"]).toBeUndefined();
    plain.sock.destroy();
  });

  test("a download artifact with a non-ASCII filename is served 200 with an ASCII-only RFC 5987 disposition", async () => {
    // Escaped literal (repo rule: source stays ASCII): Cyrillic "test" +
    // .torrent -- the exact production 0.9.6 repro shape that used to make
    // writeHead throw ERR_INVALID_CHAR and destroy the media socket
    // ("socket hang up" on the exclave's fetch).
    const payload = Buffer.from("non-ascii-download-bytes-0123456789");
    const filename = "\u0442\u0435\u0441\u0442.torrent";
    const artifactId = storeArtifact(payload, {
      mimeType: "application/octet-stream",
      filename,
    });
    // Full GET: 200 (the socket is NOT destroyed), the full body, and an
    // ASCII-only Content-Disposition -- an ASCII fallback plus the RFC 5987
    // filename* ext-value carrying the exact UTF-8 name.
    const full = await sendMedia(mediaRequest({ artifactId }), true);
    expect(full.res.status).toBe(200);
    expect(full.res.headers["content-disposition"]).toBe(
      "attachment; filename=\"____.torrent\"; filename*=UTF-8''%D1%82%D0%B5%D1%81%D1%82.torrent",
    );
    const disposition = full.res.headers["content-disposition"] ?? "";
    expect([...disposition].every((ch) => (ch.codePointAt(0) ?? 0) <= 0x7e)).toBe(true);
    expect(full.res.headers["content-type"]).toBe("application/octet-stream");
    expect(full.res.headers["content-length"]).toBe(String(payload.length));
    expect(full.body.equals(payload)).toBe(true);
    full.sock.destroy();
    // A Range request on the same artifact keeps the encoded disposition and
    // answers 206 with the exact slice.
    const ranged = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: "bytes=0-9" } }),
      true,
    );
    expect(ranged.res.status).toBe(206);
    expect(ranged.res.headers["content-disposition"]).toBe(
      "attachment; filename=\"____.torrent\"; filename*=UTF-8''%D1%82%D0%B5%D1%81%D1%82.torrent",
    );
    expect(ranged.body.equals(payload.subarray(0, 10))).toBe(true);
    ranged.sock.destroy();
  });

  test("Content-Length: 0 is accepted as an empty body (Bun client auto-appends it)", async () => {
    const artifactId = storeArtifact(Buffer.from("cl-zero"));
    const { res, sock } = await sendMedia(
      mediaRequest({ artifactId, headers: { "Content-Length": "0" } }),
    );
    expect(res.status).toBe(200);
    sock.destroy();
  });

  test("non-GET methods on the media path are rejected 400 bad_request", async () => {
    const artifactId = storeArtifact(Buffer.from("x"));
    const { res, sock } = await sendMedia(mediaRequest({ artifactId, method: "POST" }));
    expect(res.status).toBe(400);
    expect(res.headers[EGRESS_HEADER_ERROR]).toBe("bad_request");
    sock.destroy();
  });

  test("Transfer-Encoding and non-zero Content-Length are rejected 400", async () => {
    const artifactId = storeArtifact(Buffer.from("x"));
    const te = await sendMedia(
      mediaRequest({
        artifactId,
        headers: { "Transfer-Encoding": "chunked" },
        trail: "0\r\n\r\n",
      }),
    );
    expect(te.res.status).toBe(400);
    expect(te.res.headers[EGRESS_HEADER_ERROR]).toBe("bad_request");
    te.sock.destroy();
    const cl = await sendMedia(
      mediaRequest({ artifactId, headers: { "Content-Length": "5" }, trail: "hello" }),
    );
    expect(cl.res.status).toBe(400);
    expect(cl.res.headers[EGRESS_HEADER_ERROR]).toBe("bad_request");
    cl.sock.destroy();
    // A MALFORMED Content-Length ("5x") never reaches the handler: the HTTP
    // parser itself rejects it (clientError) and the socket is destroyed —
    // fail-closed either way, so assert the connection dies.
    const malformedSock = await dial(port);
    malformedSock.on("error", () => {});
    malformedSock.write(mediaRequest({ artifactId, headers: { "Content-Length": "5x" } }));
    await waitClose(malformedSock, 3_000);
  });

  test("malformed artifact ids and paths are rejected 400", async () => {
    const short = await sendMedia(mediaRequest({ artifactId: "abc" }));
    expect(short.res.status).toBe(400);
    expect(short.res.headers[EGRESS_HEADER_ERROR]).toBe("bad_request");
    short.sock.destroy();
    // Non-hex 32-char id.
    const nonHex = await sendMedia(mediaRequest({ artifactId: "z".repeat(32) }));
    expect(nonHex.res.status).toBe(400);
    nonHex.sock.destroy();
    // Extra path segment.
    const extra = await sendMedia(mediaRequest({ extraPath: "/more" }));
    expect(extra.res.status).toBe(400);
    extra.sock.destroy();
    // Query string rides into the segment and fails the hex DTO.
    const query = await sendMedia(mediaRequest({ extraPath: "?x=1" }));
    expect(query.res.status).toBe(400);
    query.sock.destroy();
  });

  test("bad token and unknown session both answer 401 auth (collapsed)", async () => {
    const artifactId = storeArtifact(Buffer.from("x"));
    const badToken = await sendMedia(mediaRequest({ artifactId, token: "d".repeat(64) }));
    expect(badToken.res.status).toBe(401);
    expect(badToken.res.headers[EGRESS_HEADER_ERROR]).toBe("auth");
    badToken.sock.destroy();
    const unknown = await sendMedia(mediaRequest({ artifactId, sessionId: "bs_nope" }));
    expect(unknown.res.status).toBe(401);
    expect(unknown.res.headers[EGRESS_HEADER_ERROR]).toBe("auth");
    unknown.sock.destroy();
  });

  test("wrong exclave id answers 401 auth", async () => {
    const artifactId = storeArtifact(Buffer.from("x"));
    const { res, sock } = await sendMedia(mediaRequest({ artifactId, exclaveId: "ex_other" }));
    expect(res.status).toBe(401);
    expect(res.headers[EGRESS_HEADER_ERROR]).toBe("auth");
    sock.destroy();
  });

  test("wrong hub boot id answers 409 boot_id_mismatch", async () => {
    const artifactId = storeArtifact(Buffer.from("x"));
    const { res, sock } = await sendMedia(mediaRequest({ artifactId, hubBootId: OTHER_BOOT_ID }));
    expect(res.status).toBe(409);
    expect(res.headers[EGRESS_HEADER_ERROR]).toBe("boot_id_mismatch");
    sock.destroy();
  });

  test("an expired grant answers 410 grant_expired", async () => {
    const artifactId = storeArtifact(Buffer.from("x"));
    // Move the clock past the registered grant expiry; the request still
    // carries the registered value (equality check passes, future check
    // fails). Reset with setSystemTime() (no arg): passing a Date freezes the
    // mock clock instead of restoring real time.
    setSystemTime(new Date(GRANT_EXPIRES_AT + 1_000));
    try {
      const { res, sock } = await sendMedia(mediaRequest({ artifactId }));
      expect(res.status).toBe(410);
      expect(res.headers[EGRESS_HEADER_ERROR]).toBe("grant_expired");
      sock.destroy();
    } finally {
      setSystemTime();
    }
  });

  test("a revoked (tombstoned) session answers 410 revoked", async () => {
    const local = makeIngress();
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-revoked" }));
    const artifactId = storeArtifact(Buffer.from("x"), { sessionId: "bs_media-revoked" });
    local.revokeSession("bs_media-revoked", "test");
    const sock = await dial(localPort);
    const reader = new SockReader(sock);
    sock.write(mediaRequest({ artifactId, sessionId: "bs_media-revoked" }));
    const head = (await reader.readUntil("\r\n\r\n")).toString("latin1");
    expect(head).toContain("410");
    expect(head).toContain(`${EGRESS_HEADER_ERROR}: revoked`);
    sock.destroy();
    await local.stop();
  });

  test("an unknown (well-formed) artifact id answers 404 not_found", async () => {
    const { res, sock } = await sendMedia(mediaRequest({ artifactId: "f".repeat(32) }));
    expect(res.status).toBe(404);
    expect(res.headers[EGRESS_HEADER_ERROR]).toBe("not_found");
    sock.destroy();
  });

  test("an artifact stored under a different boot id is not served (404)", async () => {
    const artifactId = storeArtifact(Buffer.from("x"), { hubBootId: OTHER_BOOT_ID });
    const { res, sock } = await sendMedia(mediaRequest({ artifactId }));
    expect(res.status).toBe(404);
    sock.destroy();
  });

  test("no artifact store configured answers 404 (fail-closed)", async () => {
    const local = makeIngress({ artifacts: null });
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-nostore" }));
    const sock = await dial(localPort);
    const reader = new SockReader(sock);
    sock.write(mediaRequest({ sessionId: "bs_media-nostore" }));
    const head = (await reader.readUntil("\r\n\r\n")).toString("latin1");
    expect(head).toContain("404");
    sock.destroy();
    await local.stop();
  });
});

describe("media path: activeMediaStreams cap and revoke", () => {
  test("the per-session media cap answers 429 and revoke destroys an in-flight download", async () => {
    // A dedicated ingress with a media cap of 1 and a store that allows a
    // large payload, so the first download stays in flight (the client
    // reads only the head, never drains the body).
    const bigStore = new ArtifactStore({
      sessionQuotaBytes: 256 * 1024 * 1024,
      maxArtifactBytes: 128 * 1024 * 1024,
      artifactTtlMs: 60_000,
      log: () => {},
    });
    const local = makeIngress({ artifacts: bigStore, maxActiveMediaStreamsPerSession: 1 });
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-cap" }));
    const big = Buffer.alloc(64 * 1024 * 1024, 0xab); // far beyond kernel buffers
    const artifactId = bigStore.put({
      sessionId: "bs_media-cap",
      exclaveId: EXCLAVE_ID,
      hubBootId: HUB_BOOT_ID,
      mimeType: "image/jpeg",
      data: big,
    }).artifactId;

    // First download: read only the response head; the body is never
    // drained, so the media socket stays active.
    const first = await dial(localPort);
    const firstReader = new SockReader(first);
    first.write(mediaRequest({ artifactId, sessionId: "bs_media-cap" }));
    const firstHead = (await firstReader.readUntil("\r\n\r\n")).toString("latin1");
    expect(firstHead).toContain("200");
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(local.activeMediaCount("bs_media-cap")).toBe(1);

    // Second download while the first is active: 429 media_stream_cap.
    const second = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-cap" }),
    );
    expect(second.res.status).toBe(429);
    expect(second.res.headers[EGRESS_HEADER_ERROR]).toBe("media_stream_cap");
    second.sock.destroy();

    // Revoke destroys the in-flight download synchronously.
    const closed = waitClose(first);
    local.revokeSession("bs_media-cap", "test");
    await closed;
    expect(local.activeMediaCount("bs_media-cap")).toBe(0);

    // After revoke the tombstone answers 410 revoked.
    const third = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-cap" }),
    );
    expect(third.res.status).toBe(410);
    expect(third.res.headers[EGRESS_HEADER_ERROR]).toBe("revoked");
    third.sock.destroy();

    await local.stop();
    bigStore.wipeAll();
  });
});

/** sendMedia against an explicit port (dedicated ingress instances). */
async function sendMediaTo(
  targetPort: number,
  request: string,
  readBody = false,
): Promise<{ res: MediaResponse; sock: tls.TLSSocket; body: Buffer }> {
  const sock = await dial(targetPort);
  const reader = new SockReader(sock);
  sock.write(request);
  const head = (await reader.readUntil("\r\n\r\n")).toString("latin1");
  const lines = head.split("\r\n");
  const status = Number((lines[0] ?? "").split(" ")[1] ?? "0");
  const headers: Record<string, string> = {};
  for (const line of lines.slice(1)) {
    if (line === "") break;
    const idx = line.indexOf(":");
    if (idx !== -1) headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
  }
  let body: Buffer = Buffer.alloc(0);
  if (readBody) {
    const length = Number(headers["content-length"] ?? "0");
    if (length > 0) body = await reader.readBytes(length);
  }
  return { res: { status, headers, head }, sock, body };
}

/** Build a raw phase-1 READY POST for a session id on a dedicated ingress. */
function readyRequest(sessionId: string): string {
  return (
    `POST ${EGRESS_READY_PATH} HTTP/1.1\r\n` +
    "Host: ingress.test\r\n" +
    "Connection: Upgrade\r\n" +
    `Upgrade: ${EGRESS_UPGRADE_TOKEN}\r\n` +
    `Authorization: Bearer ${TOKEN}\r\n` +
    `${EGRESS_HEADER_SESSION_ID}: ${sessionId}\r\n` +
    `${EGRESS_HEADER_EXCLAVE_ID}: ${EXCLAVE_ID}\r\n` +
    `${EGRESS_HEADER_HUB_BOOT_ID}: ${HUB_BOOT_ID}\r\n` +
    `${EGRESS_HEADER_GRANT_EXPIRES_AT}: ${GRANT_EXPIRES_AT}\r\n\r\n`
  );
}

describe("media path: grant binding edge cases", () => {
  test("a grantExpiresAt header that differs from the registered value answers 401 auth", async () => {
    const artifactId = storeArtifact(Buffer.from("x"));
    const { res, sock } = await sendMedia(
      mediaRequest({ artifactId, grantExpiresAt: GRANT_EXPIRES_AT + 1 }),
    );
    expect(res.status).toBe(401);
    expect(res.headers[EGRESS_HEADER_ERROR]).toBe("auth");
    sock.destroy();
  });

  test("an artifact of session A requested with session B's valid grant answers 404", async () => {
    const local = makeIngress();
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-a" }));
    local.registerSession(
      sessionConfig({ sessionId: "bs_media-b", exclaveId: "ex_media-b", token: "e".repeat(64) }),
    );
    const artifactId = storeArtifact(Buffer.from("x"), { sessionId: "bs_media-a" });
    const theft = await sendMediaTo(
      localPort,
      mediaRequest({
        artifactId,
        sessionId: "bs_media-b",
        exclaveId: "ex_media-b",
        token: "e".repeat(64),
      }),
    );
    expect(theft.res.status).toBe(404);
    expect(theft.res.headers[EGRESS_HEADER_ERROR]).toBe("not_found");
    theft.sock.destroy();
    await local.stop();
  });

  test("an expired artifact answers 404 not_found", async () => {
    const ttlStore = new ArtifactStore({ artifactTtlMs: 60, log: () => {} });
    const local = makeIngress({ artifacts: ttlStore });
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-ttl" }));
    const artifactId = ttlStore.put({
      sessionId: "bs_media-ttl",
      exclaveId: EXCLAVE_ID,
      hubBootId: HUB_BOOT_ID,
      mimeType: "image/jpeg",
      data: Buffer.from("x"),
    }).artifactId;
    await new Promise((resolve) => setTimeout(resolve, 150));
    const { res, sock } = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-ttl" }),
    );
    expect(res.status).toBe(404);
    expect(res.headers[EGRESS_HEADER_ERROR]).toBe("not_found");
    sock.destroy();
    await local.stop();
    ttlStore.wipeAll();
  });
});

describe("media path: artifact store wipe on revoke and grant expiry", () => {
  test("revokeSession wipes the session's artifacts from RAM", async () => {
    const localStore = new ArtifactStore({ log: () => {} });
    const local = makeIngress({ artifacts: localStore });
    await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-wipe" }));
    localStore.put({
      sessionId: "bs_media-wipe",
      exclaveId: EXCLAVE_ID,
      hubBootId: HUB_BOOT_ID,
      mimeType: "image/jpeg",
      data: Buffer.from("secret-bytes"),
    });
    expect(localStore.artifactCount("bs_media-wipe")).toBe(1);
    local.revokeSession("bs_media-wipe", "test");
    expect(localStore.artifactCount("bs_media-wipe")).toBe(0);
    await local.stop();
    localStore.wipeAll();
  });

  test("grant expiry revokes the session and wipes its artifacts from RAM", async () => {
    const localStore = new ArtifactStore({ log: () => {} });
    const local = makeIngress({ artifacts: localStore });
    const localPort = await local.start();
    const expiresAt = Date.now() + 300;
    local.registerSession(
      sessionConfig({ sessionId: "bs_media-expiring", grantExpiresAt: expiresAt }),
    );
    const artifactId = localStore.put({
      sessionId: "bs_media-expiring",
      exclaveId: EXCLAVE_ID,
      hubBootId: HUB_BOOT_ID,
      mimeType: "image/jpeg",
      data: Buffer.from("secret-bytes"),
    }).artifactId;
    expect(localStore.artifactCount("bs_media-expiring")).toBe(1);
    // Let the grant-expiry timer fire revokeSession("grant_expired").
    await new Promise((resolve) => setTimeout(resolve, 800));
    expect(localStore.artifactCount("bs_media-expiring")).toBe(0);
    const after = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-expiring", grantExpiresAt: expiresAt }),
    );
    expect(after.res.status).toBe(410);
    expect(after.res.headers[EGRESS_HEADER_ERROR]).toBe("revoked");
    after.sock.destroy();
    await local.stop();
    localStore.wipeAll();
  });
});

describe("media path: media cap is independent of the CONNECT cap", () => {
  test("a saturated media cap still allows phase-1 READY parking (101)", async () => {
    const bigStore = new ArtifactStore({
      sessionQuotaBytes: 256 * 1024 * 1024,
      maxArtifactBytes: 128 * 1024 * 1024,
      artifactTtlMs: 60_000,
      log: () => {},
    });
    const local = makeIngress({ artifacts: bigStore, maxActiveMediaStreamsPerSession: 1 });
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-indep" }));
    const big = Buffer.alloc(64 * 1024 * 1024, 0xab);
    const artifactId = bigStore.put({
      sessionId: "bs_media-indep",
      exclaveId: EXCLAVE_ID,
      hubBootId: HUB_BOOT_ID,
      mimeType: "image/jpeg",
      data: big,
    }).artifactId;

    // Hold one media download open (head read, body never drained).
    const first = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-indep" }),
    );
    expect(first.res.status).toBe(200);
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(local.activeMediaCount("bs_media-indep")).toBe(1);

    // Second media download: 429 media_stream_cap (media cap hit)...
    const second = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-indep" }),
    );
    expect(second.res.status).toBe(429);
    expect(second.res.headers[EGRESS_HEADER_ERROR]).toBe("media_stream_cap");
    second.sock.destroy();

    // ...while the CONNECT path is untouched: a phase-1 READY POST still
    // upgrades to 101 and parks in the READY pool.
    const readySock = await dial(localPort);
    const readyReader = new SockReader(readySock);
    readySock.write(readyRequest("bs_media-indep"));
    const readyHead = (await readyReader.readUntil("\r\n\r\n")).toString("latin1");
    expect(readyHead).toContain("101");
    expect(local.activeMediaCount("bs_media-indep")).toBe(1);

    first.sock.destroy();
    readySock.destroy();
    await local.stop();
    bigStore.wipeAll();
  });
});

describe("media path: destroy-fallback timer hygiene", () => {
  test("the 10s media destroy fallback is cleared after a normal and after an aborted download", async () => {
    // Spy on setTimeout/clearTimeout and track handles armed with exactly
    // the media fallback delay (10_000 ms, navigator/src/egress-ingress.ts)
    // so the assertion is scoped to media fallback timers only.
    const FALLBACK_MS = 10_000;
    const realSetTimeout = globalThis.setTimeout;
    const realClearTimeout = globalThis.clearTimeout;
    const armed: Array<{ handle: unknown; ms: number }> = [];
    const cleared = new Set<unknown>();
    globalThis.setTimeout = ((fn: () => void, ms?: number, ...args: unknown[]) => {
      const handle = realSetTimeout(fn, ms, ...args);
      armed.push({ handle, ms: ms ?? 0 });
      return handle;
    }) as typeof setTimeout;
    globalThis.clearTimeout = ((handle: unknown) => {
      cleared.add(handle);
      return realClearTimeout(handle as Parameters<typeof realClearTimeout>[0]);
    }) as typeof clearTimeout;
    try {
      const bigStore = new ArtifactStore({
        sessionQuotaBytes: 256 * 1024 * 1024,
        maxArtifactBytes: 128 * 1024 * 1024,
        artifactTtlMs: 60_000,
        log: () => {},
      });
      const local = makeIngress({ artifacts: bigStore });
      const localPort = await local.start();
      local.registerSession(sessionConfig({ sessionId: "bs_media-timer" }));
      const baseline = armed.filter((t) => t.ms === FALLBACK_MS).length;

      // (a) normal download: full body drained, res.end completes -> the
      // fallback armed for this socket must have been cleared by release().
      const smallId = bigStore.put({
        sessionId: "bs_media-timer",
        exclaveId: EXCLAVE_ID,
        hubBootId: HUB_BOOT_ID,
        mimeType: "image/jpeg",
        data: Buffer.from("timer-normal"),
      }).artifactId;
      // One reader per socket: head and body must come from the same
      // SockReader (each reader buffers its own copy of every chunk).
      const okSock = await dial(localPort);
      const okReader = new SockReader(okSock);
      okSock.write(mediaRequest({ artifactId: smallId, sessionId: "bs_media-timer" }));
      const okHead = (await okReader.readUntil("\r\n\r\n")).toString("latin1");
      expect(okHead).toContain("200");
      const okLen = Number(/content-length: (\d+)/i.exec(okHead)?.[1] ?? "0");
      await okReader.readBytes(okLen);
      await waitClose(okSock);
      await new Promise((resolve) => realSetTimeout(resolve, 50));

      // (b) aborted download: big payload, client destroys without draining
      // -> socket close -> release() must clear the fallback too.
      const bigId = bigStore.put({
        sessionId: "bs_media-timer",
        exclaveId: EXCLAVE_ID,
        hubBootId: HUB_BOOT_ID,
        mimeType: "image/jpeg",
        data: Buffer.alloc(64 * 1024 * 1024, 0xab),
      }).artifactId;
      const abort = await sendMediaTo(
        localPort,
        mediaRequest({ artifactId: bigId, sessionId: "bs_media-timer" }),
      );
      expect(abort.res.status).toBe(200);
      abort.sock.destroy();
      await waitClose(abort.sock);
      await new Promise((resolve) => realSetTimeout(resolve, 50));

      const mediaTimers = armed.slice(baseline).filter((t) => t.ms === FALLBACK_MS);
      expect(mediaTimers.length).toBe(2);
      for (const t of mediaTimers) {
        expect(cleared.has(t.handle)).toBe(true);
      }
      expect(local.activeMediaCount("bs_media-timer")).toBe(0);
      await local.stop();
      bigStore.wipeAll();
    } finally {
      globalThis.setTimeout = realSetTimeout;
      globalThis.clearTimeout = realClearTimeout;
    }
  });
});

// ---------------------------------------------------------------------------
// Phase 1: HTTP Range (RFC 9110) on the media route — single ranges only.
// ---------------------------------------------------------------------------

describe("media path: Range (RFC 9110) single-range support", () => {
  test("200 without Range advertises Accept-Ranges: bytes", async () => {
    const payload = Buffer.from("0123456789abcdef");
    const artifactId = storeArtifact(payload);
    const { res, sock, body } = await sendMedia(mediaRequest({ artifactId }), true);
    expect(res.status).toBe(200);
    expect(res.headers["accept-ranges"]).toBe("bytes");
    expect(res.headers["content-length"]).toBe(String(payload.length));
    expect(body.equals(payload)).toBe(true);
    sock.destroy();
  });

  test("206 for bytes=start-end with exact Content-Range/Content-Length and the slice", async () => {
    const payload = Buffer.from("0123456789abcdef"); // 16 bytes
    const artifactId = storeArtifact(payload);
    const { res, sock, body } = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: "bytes=4-9" } }),
      true,
    );
    expect(res.status).toBe(206);
    expect(res.headers["content-range"]).toBe("bytes 4-9/16");
    expect(res.headers["content-length"]).toBe("6");
    expect(res.headers["accept-ranges"]).toBe("bytes");
    expect(res.headers["content-type"]).toBe("image/jpeg");
    expect(body.equals(payload.subarray(4, 10))).toBe(true);
    sock.destroy();
  });

  test("206 for bytes=start- (tail) and bytes=-suffix (from the end)", async () => {
    const payload = Buffer.from("0123456789abcdef");
    const artifactId = storeArtifact(payload);
    const tail = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: "bytes=12-" } }),
      true,
    );
    expect(tail.res.status).toBe(206);
    expect(tail.res.headers["content-range"]).toBe("bytes 12-15/16");
    expect(tail.body.equals(payload.subarray(12))).toBe(true);
    tail.sock.destroy();

    const suffix = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: "bytes=-4" } }),
      true,
    );
    expect(suffix.res.status).toBe(206);
    expect(suffix.res.headers["content-range"]).toBe("bytes 12-15/16");
    expect(suffix.body.equals(payload.subarray(12))).toBe(true);
    suffix.sock.destroy();
  });

  test("206 clamps end past the artifact size; a suffix >= total yields the whole artifact", async () => {
    const payload = Buffer.from("0123456789abcdef");
    const artifactId = storeArtifact(payload);
    const clamped = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: "bytes=10-9999" } }),
      true,
    );
    expect(clamped.res.status).toBe(206);
    expect(clamped.res.headers["content-range"]).toBe("bytes 10-15/16");
    expect(clamped.body.equals(payload.subarray(10))).toBe(true);
    clamped.sock.destroy();

    const whole = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: "bytes=-9999" } }),
      true,
    );
    expect(whole.res.status).toBe(206);
    expect(whole.res.headers["content-range"]).toBe("bytes 0-15/16");
    expect(whole.body.equals(payload)).toBe(true);
    whole.sock.destroy();
  });

  test("416 with Content-Range bytes-STAR/total for unsatisfiable and multi-range", async () => {
    const payload = Buffer.from("0123456789abcdef");
    const artifactId = storeArtifact(payload);
    const unsat = await sendMedia(mediaRequest({ artifactId, headers: { Range: "bytes=16-" } }));
    expect(unsat.res.status).toBe(416);
    expect(unsat.res.headers["content-range"]).toBe("bytes */16");
    expect(unsat.res.headers["accept-ranges"]).toBe("bytes");
    expect(unsat.res.headers[EGRESS_HEADER_ERROR]).toBe("range_not_satisfiable");
    unsat.sock.destroy();

    const multi = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: "bytes=0-1,3-4" } }),
    );
    expect(multi.res.status).toBe(416);
    expect(multi.res.headers["content-range"]).toBe("bytes */16");
    expect(multi.res.headers[EGRESS_HEADER_ERROR]).toBe("range_not_satisfiable");
    multi.sock.destroy();

    const zeroSuffix = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: "bytes=-0" } }),
    );
    expect(zeroSuffix.res.status).toBe(416);
    zeroSuffix.sock.destroy();
  });

  test("400 bad_request for invalid Range syntax", async () => {
    const artifactId = storeArtifact(Buffer.from("0123456789abcdef"));
    // (Trailing OWS is stripped by the HTTP parser before the app sees the
    // value, so "bytes=0-1 " legitimately parses as a valid range.)
    for (const range of ["bytes=abc", "bytes=5-2", "bytes=-", "items=0-1", "bytes=1-2-3"]) {
      const { res, sock } = await sendMedia(
        mediaRequest({ artifactId, headers: { Range: range } }),
      );
      expect(res.status).toBe(400);
      expect(res.headers[EGRESS_HEADER_ERROR]).toBe("bad_request");
      sock.destroy();
    }
  });

  test("400 bad_request for a Range header over the shared 128-char cap", async () => {
    // The shared @muzzle/protocol/egress-dto MediaRangeHeaderDto caps the
    // header at 128 chars on every surface (the ingress copy this replaced
    // had no length cap at all).
    const artifactId = storeArtifact(Buffer.from("0123456789abcdef"));
    const overCap = `bytes=${"0".repeat(200)}-1`;
    const { res, sock } = await sendMedia(
      mediaRequest({ artifactId, headers: { Range: overCap } }),
    );
    expect(res.status).toBe(400);
    expect(res.headers[EGRESS_HEADER_ERROR]).toBe("bad_request");
    sock.destroy();
  });

  test("a Range request for an unknown artifact still answers 404", async () => {
    const { res, sock } = await sendMedia(
      mediaRequest({ artifactId: "f".repeat(32), headers: { Range: "bytes=0-1" } }),
    );
    expect(res.status).toBe(404);
    expect(res.headers[EGRESS_HEADER_ERROR]).toBe("not_found");
    sock.destroy();
  });
});

// ---------------------------------------------------------------------------
// Phase 1: media-only retention after close (closed recordings) — the READY
// pool and CONNECT die immediately, media GETs stay authorized for a bounded
// window, then the session is fully revoked (wipe + tombstone).
// ---------------------------------------------------------------------------

describe("media path: media-only retention window after close", () => {
  test("suspendForMediaRetention tears down established pending/active/media streams", async () => {
    const localStore = new ArtifactStore({ log: () => {} });
    const local = makeIngress({ artifacts: localStore, openTimeoutMs: 500 });
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-teardown" }));
    // Large artifact: the in-flight download cannot finish while the client
    // never reads the body.
    const artifactId = localStore.put({
      sessionId: "bs_media-teardown",
      exclaveId: EXCLAVE_ID,
      hubBootId: HUB_BOOT_ID,
      mimeType: "video/webm",
      data: Buffer.alloc(8 * 1024 * 1024, 0x5a),
    }).artifactId;

    // READY pool: three parked sockets — one stays parked, one is claimed
    // pending and one active below.
    const parkA = await dial(localPort);
    const readerA = new SockReader(parkA);
    parkA.write(readyRequest("bs_media-teardown"));
    expect(
      (await readerA.readUntil("\r\n\r\n")).toString("latin1").startsWith("HTTP/1.1 101"),
    ).toBe(true);
    const parkB = await dial(localPort);
    const readerB = new SockReader(parkB);
    parkB.write(readyRequest("bs_media-teardown"));
    expect(
      (await readerB.readUntil("\r\n\r\n")).toString("latin1").startsWith("HTTP/1.1 101"),
    ).toBe(true);
    const parkC = await dial(localPort);
    const readerC = new SockReader(parkC);
    parkC.write(readyRequest("bs_media-teardown"));
    expect(
      (await readerC.readUntil("\r\n\r\n")).toString("latin1").startsWith("HTTP/1.1 101"),
    ).toBe(true);
    expect(local.readyCount("bs_media-teardown")).toBe(3);

    // Pending CONNECT: claim parkA and never answer the CONNECT — the
    // negotiation stays in flight (tracked in pendingStreams).
    const pendingOutcome = local.openStream("bs_media-teardown", "example.com", 443).then(
      () => "resolved" as const,
      (err: unknown) => err as Error,
    );
    await readerA.readUntil("\r\n\r\n"); // the CONNECT request heading out
    expect(local.pendingCount("bs_media-teardown")).toBe(1);

    // Active stream: claim parkB and answer 200 — the negotiation settles
    // into activeStreams.
    const activePromise = local.openStream("bs_media-teardown", "example.com", 443);
    await readerB.readUntil("\r\n\r\n");
    parkB.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    const activeStream = await activePromise;
    expect(local.activeCount("bs_media-teardown")).toBe(1);

    // In-flight media download: read the response head only, never the body
    // (tracked in activeMediaStreams until the socket dies).
    const mediaSock = await dial(localPort);
    const mediaReader = new SockReader(mediaSock);
    mediaSock.write(mediaRequest({ artifactId, sessionId: "bs_media-teardown" }));
    const mediaHead = (await mediaReader.readUntil("\r\n\r\n")).toString("latin1");
    expect(mediaHead.startsWith("HTTP/1.1 200")).toBe(true);
    expect(local.activeMediaCount("bs_media-teardown")).toBe(1);

    // Suspend: the whole kill set (READY pool + pending + active + media)
    // goes down synchronously; the session stays registered media-only.
    const closedA = waitClose(parkA);
    const closedB = waitClose(activeStream);
    const closedC = waitClose(parkC);
    const closedMedia = waitClose(mediaSock);
    expect(local.suspendForMediaRetention("bs_media-teardown", 60_000)).toBe(true);
    await closedA;
    await closedB;
    await closedC;
    await closedMedia;
    expect(local.readyCount("bs_media-teardown")).toBe(0);
    expect(local.pendingCount("bs_media-teardown")).toBe(0);
    expect(local.activeCount("bs_media-teardown")).toBe(0);
    expect(local.activeMediaCount("bs_media-teardown")).toBe(0);

    // The pending openStream never yields a live stream: its socket died
    // mid-negotiation and the retry loop finds no READY socket left.
    expect(await pendingOutcome).toBeInstanceOf(Error);

    // The session itself survives as media-only: a fresh media GET inside
    // the window is still grant-authorized.
    const during = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-teardown" }),
    );
    expect(during.res.status).toBe(200);
    during.sock.destroy();

    await local.stop();
    localStore.wipeAll();
  });

  test("suspended session: media GET works, READY answers 410, openStream refuses; window end revokes", async () => {
    const localStore = new ArtifactStore({ log: () => {} });
    const local = makeIngress({ artifacts: localStore });
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-ret" }));
    const artifactId = localStore.put({
      sessionId: "bs_media-ret",
      exclaveId: EXCLAVE_ID,
      hubBootId: HUB_BOOT_ID,
      mimeType: "video/webm",
      data: Buffer.from("webm-bytes"),
    }).artifactId;

    expect(local.suspendForMediaRetention("bs_media-ret", 400)).toBe(true);

    // Media GET still authorized inside the window (with a Range, too).
    const media = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-ret", headers: { Range: "bytes=0-3" } }),
      true,
    );
    expect(media.res.status).toBe(206);
    expect(media.res.headers["content-range"]).toBe("bytes 0-3/10");
    expect(media.body.toString()).toBe("webm");
    media.sock.destroy();

    // Phase-1 READY on a media-only session answers 410 revoked.
    const readySock = await dial(localPort);
    const readyReader = new SockReader(readySock);
    readySock.write(readyRequest("bs_media-ret"));
    const readyHead = (await readyReader.readUntil("\r\n\r\n")).toString("latin1");
    expect(readyHead.startsWith("HTTP/1.1 410")).toBe(true);
    expect(readyHead).toContain(`${EGRESS_HEADER_ERROR}: revoked`);
    readySock.destroy();

    // openStream refuses a media-only session.
    await expect(local.openStream("bs_media-ret", "example.com", 443)).rejects.toMatchObject({
      code: "revoked",
    });

    // After the window the session is fully revoked: media answers 410 and the
    // artifact is wiped from RAM.
    await new Promise((resolve) => setTimeout(resolve, 600));
    const after = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-ret" }),
    );
    expect(after.res.status).toBe(410);
    expect(after.res.headers[EGRESS_HEADER_ERROR]).toBe("revoked");
    after.sock.destroy();
    expect(localStore.artifactCount("bs_media-ret")).toBe(0);
    await local.stop();
    localStore.wipeAll();
  });

  test("revokeSession during the retention window wipes immediately", async () => {
    const localStore = new ArtifactStore({ log: () => {} });
    const local = makeIngress({ artifacts: localStore });
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-ret2" }));
    localStore.put({
      sessionId: "bs_media-ret2",
      exclaveId: EXCLAVE_ID,
      hubBootId: HUB_BOOT_ID,
      mimeType: "video/webm",
      data: Buffer.from("webm"),
    });
    local.suspendForMediaRetention("bs_media-ret2", 60_000);
    expect(local.revokeSession("bs_media-ret2", "explicit revoke")).toBe(true);
    expect(localStore.artifactCount("bs_media-ret2")).toBe(0);
    const after = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId: "0".repeat(32), sessionId: "bs_media-ret2" }),
    );
    expect(after.res.status).toBe(410);
    after.sock.destroy();
    await local.stop();
    localStore.wipeAll();
  });

  test("suspendForMediaRetention re-entry never leaks the previous timer (short window extended)", async () => {
    const localStore = new ArtifactStore({ log: () => {} });
    const local = makeIngress({ artifacts: localStore });
    const localPort = await local.start();
    local.registerSession(sessionConfig({ sessionId: "bs_media-reentry" }));
    const artifactId = localStore.put({
      sessionId: "bs_media-reentry",
      exclaveId: EXCLAVE_ID,
      hubBootId: HUB_BOOT_ID,
      mimeType: "video/webm",
      data: Buffer.from("webm"),
    }).artifactId;
    // Arm a SHORT window, then immediately re-suspend with a LONG one: the
    // stale short timer must be cleared, so the session stays media-only past
    // the short deadline (with the leak, the stale timer would revoke it).
    expect(local.suspendForMediaRetention("bs_media-reentry", 1_200)).toBe(true);
    expect(local.suspendForMediaRetention("bs_media-reentry", 60_000)).toBe(true);
    await new Promise((resolve) => setTimeout(resolve, 1_800));
    const during = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-reentry" }),
      true,
    );
    expect(during.res.status).toBe(200); // still inside the extended window
    expect(during.body.toString()).toBe("webm");
    during.sock.destroy();
    // Re-suspend on a revoked session is refused.
    expect(local.revokeSession("bs_media-reentry", "test cleanup")).toBe(true);
    expect(local.suspendForMediaRetention("bs_media-reentry", 60_000)).toBe(false);
    const after = await sendMediaTo(
      localPort,
      mediaRequest({ artifactId, sessionId: "bs_media-reentry" }),
    );
    expect(after.res.status).toBe(410);
    after.sock.destroy();
    await local.stop();
    localStore.wipeAll();
  });
});
