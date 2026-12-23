/**
 * Unit tests for the exclave-side media artifact download
 * (clients/basic/src/egress/manager.ts: fetchArtifactBytes +
 * EgressManager.fetchArtifact — Phase 0 binary streaming, ticket
 * bafyreicootmseyaxb25yirxhboh2wliafv2pd35rakfyyve2n6sxcitbkq).
 *
 * A fake navigator ingress (TLS server on loopback, real SPKI pin in the
 * grant) raw-parses the header-only `GET /media/artifacts/:id`, checks the
 * grant headers and answers either 200 with the artifact bytes (Content-
 * Length / Content-Type / nosniff / no-store) or a scripted error status
 * with X-Muzzle-Error. Covers: success, sha256 mismatch, oversize descriptor
 * (refused before dialing), body over maxBytes, content-length / mime
 * mismatch, 404/410/429 statuses, fatal 410 stopping the manager, pin
 * mismatch, expired grant, and the no-token/no-bytes-in-errors invariant.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash, X509Certificate } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import tls from "node:tls";
import type { EgressGrant, MediaArtifactDescriptor } from "@muzzle/protocol/egress-policy";
import { EGRESS_HEADER_ERROR, mediaArtifactPath } from "@muzzle/protocol/egress-policy";
import { spkiPinOfCertificate } from "@muzzle/protocol/x509";
import { EgressManager, FetchArtifactError, fetchArtifactBytes } from "./manager";

const hasOpenssl = Bun.which("openssl") !== null;

const SESSION_ID = "bs_fetch-1";
const EXCLAVE_ID = "ex_fetch-1";
const TOKEN = "e".repeat(64);
const HUB_BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";

let dir: string;
let certPin: string;
let server: tls.Server;
let port: number;

/** Scripted answers the fake ingress can give. */
type MediaAnswer =
  | {
      kind: "ok";
      body: Buffer;
      contentLengthOverride?: string;
      mimeOverride?: string;
      extraBody?: Buffer;
    }
  | { kind: "error"; status: number; code: string };

let answer: MediaAnswer = { kind: "ok", body: Buffer.alloc(0) };
/** Every parsed media request head (headers only — never the token value). */
const requests: Array<{ method: string; path: string; sessionId: string; hasAuth: boolean }> = [];

beforeAll(async () => {
  if (!hasOpenssl) throw new Error("openssl is required for the fetch tests");
  dir = mkdtempSync(join(tmpdir(), "muzzle-fetch-"));
  const run = (args: string[]): void => {
    const result = Bun.spawnSync({
      cmd: ["openssl", ...args],
      cwd: dir,
      stdout: "pipe",
      stderr: "pipe",
    });
    if (result.exitCode !== 0) {
      throw new Error(`openssl failed: ${result.stderr.toString()}`);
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
  certPin = spkiPinOfCertificate(new X509Certificate(readFileSync(join(dir, "ingress.crt"))));
  server = tls.createServer({
    key: readFileSync(join(dir, "ingress.key")),
    cert: readFileSync(join(dir, "ingress.crt")),
  });
  server.on("secureConnection", (sock: tls.TLSSocket) => {
    sock.on("error", () => {});
    let buf = Buffer.alloc(0);
    sock.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      const head = buf.subarray(0, idx).toString("latin1");
      const lines = head.split("\r\n");
      const [method = "", path = ""] = (lines[0] ?? "").split(" ");
      const headers: Record<string, string> = {};
      for (const line of lines.slice(1)) {
        const c = line.indexOf(":");
        if (c !== -1) headers[line.slice(0, c).trim().toLowerCase()] = line.slice(c + 1).trim();
      }
      requests.push({
        method,
        path,
        sessionId: headers["x-muzzle-session-id"] ?? "",
        hasAuth: (headers.authorization ?? "").startsWith("Bearer "),
      });
      if (answer.kind === "error") {
        const statusText: Record<number, string> = {
          400: "Bad Request",
          401: "Unauthorized",
          404: "Not Found",
          410: "Gone",
          429: "Too Many Requests",
        };
        sock.end(
          `HTTP/1.1 ${answer.status} ${statusText[answer.status] ?? "Error"}\r\n` +
            `${EGRESS_HEADER_ERROR}: ${answer.code}\r\n` +
            "Connection: close\r\nContent-Length: 0\r\n\r\n",
          () => sock.destroy(),
        );
        return;
      }
      const body = Buffer.concat([answer.body, answer.extraBody ?? Buffer.alloc(0)]);
      sock.write(
        "HTTP/1.1 200 OK\r\n" +
          `Content-Type: ${answer.mimeOverride ?? "image/jpeg"}\r\n` +
          `Content-Length: ${answer.contentLengthOverride ?? String(answer.body.length)}\r\n` +
          "X-Content-Type-Options: nosniff\r\n" +
          "Cache-Control: no-store\r\n" +
          "Connection: close\r\n\r\n",
      );
      sock.end(body, () => sock.destroy());
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as { port: number }).port;
});

afterAll(() => {
  server.close();
  rmSync(dir, { recursive: true, force: true });
});

function makeGrant(overrides: Partial<EgressGrant> = {}): EgressGrant {
  return {
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    token: TOKEN,
    grantExpiresAt: Date.now() + 3_600_000,
    hubBootId: HUB_BOOT_ID,
    ingressHost: "127.0.0.1",
    ingressPort: port,
    ingressSpkiPins: [certPin],
    allowedPorts: [443],
    ...overrides,
  };
}

function makeDescriptor(
  body: Buffer,
  overrides: Partial<MediaArtifactDescriptor> = {},
): MediaArtifactDescriptor {
  return {
    artifactId: "f".repeat(32),
    mimeType: "image/jpeg",
    byteLength: body.length,
    sha256: createHash("sha256").update(body).digest("hex"),
    expiresAt: Date.now() + 300_000,
    ...overrides,
  };
}

describe("fetchArtifactBytes", () => {
  test("downloads the raw bytes over the pinned TLS stream and validates sha256", async () => {
    const body = Buffer.from("fake-jpeg-\x00\xff-binary-payload");
    answer = { kind: "ok", body };
    const grant = makeGrant();
    const descriptor = makeDescriptor(body);
    const bytes = await fetchArtifactBytes(grant, descriptor);
    expect(bytes.equals(body)).toBe(true);
    // The request was a header-only GET on the media path with the grant headers.
    const req = requests[requests.length - 1];
    expect(req?.method).toBe("GET");
    expect(req?.path).toBe(mediaArtifactPath(descriptor.artifactId));
    expect(req?.sessionId).toBe(SESSION_ID);
    expect(req?.hasAuth).toBe(true);
  });

  test("a sha256 mismatch fails structured and never leaks bytes or token", async () => {
    const body = Buffer.from("actual-bytes");
    answer = { kind: "ok", body };
    const descriptor = makeDescriptor(body, { sha256: "0".repeat(64) });
    const err = await fetchArtifactBytes(makeGrant(), descriptor).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect((err as FetchArtifactError).code).toBe("sha_mismatch");
    expect((err as Error).message).not.toContain(TOKEN);
    expect((err as Error).message).not.toContain("actual-bytes");
  });

  test("an oversize descriptor is refused before dialing", async () => {
    answer = { kind: "ok", body: Buffer.from("x") };
    const before = requests.length;
    const descriptor = makeDescriptor(Buffer.from("x"), { byteLength: 3 * 1024 * 1024 });
    const err = await fetchArtifactBytes(makeGrant(), descriptor).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect((err as FetchArtifactError).code).toBe("oversize");
    expect(requests.length).toBe(before); // no dial happened
  });

  test("a short body (fewer bytes than declared) fails closed without leaking", async () => {
    // The server declares 10 but sends 5 and closes. The HTTP parser itself
    // errors on the truncated body (surfaced as transport); our own
    // length/sha checks are the backstop. Either way: structured failure,
    // never a partial buffer returned as success.
    answer = { kind: "ok", body: Buffer.from("01234"), contentLengthOverride: "10" };
    const descriptor = makeDescriptor(Buffer.from("0123456789"));
    const err = await fetchArtifactBytes(makeGrant(), descriptor).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect(["bad_length", "transport"]).toContain((err as FetchArtifactError).code);
    expect((err as Error).message).not.toContain("01234");
  });

  test("a body longer than the declared Content-Length fails closed (structured, no leak)", async () => {
    const body = Buffer.from("0123456789");
    answer = { kind: "ok", body, extraBody: Buffer.alloc(64, 0x61) };
    const descriptor = makeDescriptor(body);
    const err = await fetchArtifactBytes(makeGrant(), descriptor, { maxBytes: 10 }).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(FetchArtifactError);
    // The parser may surface this as a transport error before the byte cap
    // fires — either way it is a structured failure without the payload.
    expect(["oversize", "transport"]).toContain((err as FetchArtifactError).code);
    expect((err as Error).message).not.toContain("aaaa");
  });

  test("content-length and mime mismatches fail structured", async () => {
    const body = Buffer.from("0123456789");
    answer = { kind: "ok", body, contentLengthOverride: "999" };
    let err = await fetchArtifactBytes(makeGrant(), makeDescriptor(body)).catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("bad_content_length");
    answer = { kind: "ok", body, mimeOverride: "text/html" };
    err = await fetchArtifactBytes(makeGrant(), makeDescriptor(body)).catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("bad_mime");
  });

  test("error statuses map to their X-Muzzle-Error code", async () => {
    answer = { kind: "error", status: 404, code: "not_found" };
    let err = await fetchArtifactBytes(makeGrant(), makeDescriptor(Buffer.from("x"))).catch(
      (e: unknown) => e,
    );
    expect((err as FetchArtifactError).code).toBe("not_found");
    expect((err as FetchArtifactError).httpStatus).toBe(404);
    answer = { kind: "error", status: 429, code: "media_stream_cap" };
    err = await fetchArtifactBytes(makeGrant(), makeDescriptor(Buffer.from("x"))).catch(
      (e: unknown) => e,
    );
    expect((err as FetchArtifactError).code).toBe("media_stream_cap");
    answer = { kind: "error", status: 401, code: "auth" };
    err = await fetchArtifactBytes(makeGrant(), makeDescriptor(Buffer.from("x"))).catch(
      (e: unknown) => e,
    );
    expect((err as FetchArtifactError).code).toBe("auth");
    expect((err as FetchArtifactError).httpStatus).toBe(401);
  });

  test("an expired grant fails closed before dialing", async () => {
    answer = { kind: "ok", body: Buffer.from("x") };
    const before = requests.length;
    const err = await fetchArtifactBytes(
      makeGrant({ grantExpiresAt: Date.now() - 1 }),
      makeDescriptor(Buffer.from("x")),
    ).catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("grant_expired");
    expect(requests.length).toBe(before);
  });

  test("an SPKI pin mismatch is fatal (PinMismatchError)", async () => {
    answer = { kind: "ok", body: Buffer.from("x") };
    const grant = makeGrant({
      ingressSpkiPins: ["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
    });
    await expect(fetchArtifactBytes(grant, makeDescriptor(Buffer.from("x")))).rejects.toThrow(
      /pin/i,
    );
  });

  test("a malformed artifactId or sha256 fails closed before dialing (bad_descriptor, no socket)", async () => {
    // The artifactId rides into the request path and the sha256 is a
    // comparison value: a hostile/malformed descriptor must never be dialed.
    answer = { kind: "ok", body: Buffer.from("x") };
    const before = requests.length;
    const good = makeDescriptor(Buffer.from("x"));
    const badIds = [
      "../evil",
      "abc/def",
      `${good.artifactId}?x=1`,
      `${good.artifactId}%2f..%2f`,
      "f".repeat(33),
      "f".repeat(31),
      "",
      "ABCDEF0123456789ABCDEF0123456789", // uppercase hex is not accepted
    ];
    for (const artifactId of badIds) {
      const err = await fetchArtifactBytes(makeGrant(), { ...good, artifactId }).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(FetchArtifactError);
      expect((err as FetchArtifactError).code).toBe("bad_descriptor");
      expect((err as FetchArtifactError).httpStatus).toBe(0);
      expect((err as Error).message).not.toContain(TOKEN);
    }
    const badShas = ["xyz", "f".repeat(63), "g".repeat(64), ""];
    for (const sha256 of badShas) {
      const err = await fetchArtifactBytes(makeGrant(), { ...good, sha256 }).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(FetchArtifactError);
      expect((err as FetchArtifactError).code).toBe("bad_descriptor");
    }
    expect(requests.length).toBe(before); // no dial happened for any of them
  });
});

describe("EgressManager.fetchArtifact", () => {
  test("downloads via the manager's own pinned dial", async () => {
    const body = Buffer.from("manager-fetched-bytes");
    answer = { kind: "ok", body };
    const manager = new EgressManager({ grant: makeGrant(), poolSize: 1, log: () => {} });
    try {
      const bytes = await manager.fetchArtifact(makeDescriptor(body));
      expect(bytes.equals(body)).toBe(true);
      expect(manager.isStopped).toBe(false);
    } finally {
      manager.stop("test");
    }
  });

  test("a 410 revoked answer stops the manager (fatal session verdict)", async () => {
    answer = { kind: "error", status: 410, code: "revoked" };
    const manager = new EgressManager({ grant: makeGrant(), poolSize: 1, log: () => {} });
    const err = await manager
      .fetchArtifact(makeDescriptor(Buffer.from("x")))
      .catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("revoked");
    expect(manager.isStopped).toBe(true);
  });

  test("a 404 answer does not stop the manager", async () => {
    answer = { kind: "error", status: 404, code: "not_found" };
    const manager = new EgressManager({ grant: makeGrant(), poolSize: 1, log: () => {} });
    try {
      const err = await manager
        .fetchArtifact(makeDescriptor(Buffer.from("x")))
        .catch((e: unknown) => e);
      expect((err as FetchArtifactError).code).toBe("not_found");
      expect(manager.isStopped).toBe(false);
    } finally {
      manager.stop("test");
    }
  });

  test("a stopped manager refuses without dialing", async () => {
    answer = { kind: "ok", body: Buffer.from("x") };
    const manager = new EgressManager({ grant: makeGrant(), poolSize: 1, log: () => {} });
    manager.stop("test");
    const before = requests.length;
    const err = await manager
      .fetchArtifact(makeDescriptor(Buffer.from("x")))
      .catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("stopped");
    expect(requests.length).toBe(before);
  });

  test("an SPKI pin mismatch during fetchArtifact stops the manager with pin_mismatch", async () => {
    // poolSize 0: the pool never dials, so the ONLY pin verdict comes from
    // fetchArtifact's own dial — this isolates the fetchArtifact catch path.
    answer = { kind: "ok", body: Buffer.from("x") };
    const reasons: string[] = [];
    const manager = new EgressManager({
      grant: makeGrant({
        ingressSpkiPins: ["sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
      }),
      poolSize: 0,
      log: () => {},
      onStop: (reason) => reasons.push(reason),
    });
    const err = await manager
      .fetchArtifact(makeDescriptor(Buffer.from("x")))
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).name).toBe("PinMismatchError");
    expect(manager.isStopped).toBe(true);
    expect(reasons).toEqual(["pin_mismatch"]);
  });

  test("a malformed descriptor is bad_descriptor, never dials, and does not stop the manager", async () => {
    answer = { kind: "ok", body: Buffer.from("x") };
    const manager = new EgressManager({ grant: makeGrant(), poolSize: 0, log: () => {} });
    try {
      const before = requests.length;
      const good = makeDescriptor(Buffer.from("x"));
      const err = await manager
        .fetchArtifact({ ...good, artifactId: "../evil" })
        .catch((e: unknown) => e);
      expect(err).toBeInstanceOf(FetchArtifactError);
      expect((err as FetchArtifactError).code).toBe("bad_descriptor");
      expect(requests.length).toBe(before);
      expect(manager.isStopped).toBe(false);
    } finally {
      manager.stop("test");
    }
  });
});
