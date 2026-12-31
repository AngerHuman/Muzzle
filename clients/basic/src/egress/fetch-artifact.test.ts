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
import {
  EGRESS_HEADER_ERROR,
  mediaArtifactPath,
  resolveMediaRange,
} from "@muzzle/protocol/egress-policy";
import { spkiPinOfCertificate } from "@muzzle/protocol/x509";
import {
  EgressManager,
  FetchArtifactError,
  fetchArtifactBytes,
  fetchArtifactRangeBytes,
} from "./manager";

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
      /** Answer 200 with the whole body even when a Range was sent. */
      ignoreRange?: boolean;
      /** Hostile 206 overrides (characterization tests). */
      contentRangeOverride?: string;
      rangeContentLengthOverride?: string;
      rangeBodyOverride?: Buffer;
    }
  | { kind: "error"; status: number; code: string };

let answer: MediaAnswer = { kind: "ok", body: Buffer.alloc(0) };
/** Every parsed media request head (headers only — never the token value). */
const requests: Array<{
  method: string;
  path: string;
  sessionId: string;
  hasAuth: boolean;
  range?: string;
}> = [];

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
        range: headers["range"],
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
      const rangeHeader = headers["range"];
      if (rangeHeader !== undefined && answer.ignoreRange !== true) {
        // Range-aware fake: classify like the real navigator (protocol helper).
        const resolution = resolveMediaRange(rangeHeader, body.length);
        if (resolution.kind === "syntax") {
          sock.end(
            "HTTP/1.1 400 Bad Request\r\n" +
              `${EGRESS_HEADER_ERROR}: bad_request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`,
            () => sock.destroy(),
          );
          return;
        }
        if (resolution.kind !== "range") {
          // multi / unsatisfiable → 416 with Content-Range: bytes STAR/total
          sock.end(
            "HTTP/1.1 416 Range Not Satisfiable\r\n" +
              `${EGRESS_HEADER_ERROR}: range_not_satisfiable\r\n` +
              `Content-Range: bytes */${body.length}\r\n` +
              "Accept-Ranges: bytes\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            () => sock.destroy(),
          );
          return;
        }
        const slice =
          answer.rangeBodyOverride ?? body.subarray(resolution.start, resolution.end + 1);
        sock.write(
          "HTTP/1.1 206 Partial Content\r\n" +
            `Content-Type: ${answer.mimeOverride ?? "image/jpeg"}\r\n` +
            `Content-Range: ${
              answer.contentRangeOverride ??
              `bytes ${resolution.start}-${resolution.end}/${body.length}`
            }\r\n` +
            `Content-Length: ${answer.rangeContentLengthOverride ?? String(slice.length)}\r\n` +
            "Accept-Ranges: bytes\r\nX-Content-Type-Options: nosniff\r\n" +
            "Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        );
        sock.end(slice, () => sock.destroy());
        return;
      }
      sock.write(
        "HTTP/1.1 200 OK\r\n" +
          `Content-Type: ${answer.mimeOverride ?? "image/jpeg"}\r\n` +
          `Content-Length: ${answer.contentLengthOverride ?? String(answer.body.length)}\r\n` +
          "Accept-Ranges: bytes\r\nX-Content-Type-Options: nosniff\r\n" +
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

  test("a bad mimeType or expiresAt fails closed as bad_descriptor before dialing (no leaks)", async () => {
    // The shared DTO now owns the whole descriptor shape: a mimeType outside
    // MEDIA_ARTIFACT_MIME_TYPES or a negative/non-integer expiresAt is
    // rejected before any dial, and the error never echoes the raw values.
    answer = { kind: "ok", body: Buffer.from("x") };
    const before = requests.length;
    const good = makeDescriptor(Buffer.from("x"));
    const badDescriptors: Array<Partial<MediaArtifactDescriptor>> = [
      { mimeType: "text/html" },
      { mimeType: "image/gif" },
      { mimeType: 42 as unknown as string },
      { expiresAt: -1 },
      { expiresAt: 1.5 },
      { expiresAt: Number.NaN },
      { expiresAt: "1800000000000" as unknown as number },
      { byteLength: 0 },
      { byteLength: 1.5 },
      { byteLength: 21 * 1024 * 1024 }, // over the DTO's largest per-artifact cap
    ];
    for (const bad of badDescriptors) {
      const err = await fetchArtifactBytes(makeGrant(), { ...good, ...bad }).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(FetchArtifactError);
      expect((err as FetchArtifactError).code).toBe("bad_descriptor");
      expect((err as FetchArtifactError).httpStatus).toBe(0);
      // No secret/hostile content in the message: only the rule code.
      expect((err as Error).message).not.toContain(TOKEN);
      expect((err as Error).message).not.toContain("text/html");
      expect((err as Error).message).not.toContain("image/gif");
    }
    expect(requests.length).toBe(before); // no dial happened for any of them
  });

  test("an unknown extra key on the descriptor is rejected (strict DTO) before dialing", async () => {
    answer = { kind: "ok", body: Buffer.from("x") };
    const before = requests.length;
    const good = makeDescriptor(Buffer.from("x"));
    const err = await fetchArtifactBytes(makeGrant(), {
      ...good,
      injected: "hostile",
    } as MediaArtifactDescriptor).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect((err as FetchArtifactError).code).toBe("bad_descriptor");
    expect((err as Error).message).not.toContain("hostile");
    expect(requests.length).toBe(before);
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

describe("fetchArtifactRangeBytes (Phase 1, RFC 9110 single ranges)", () => {
  test("206 bytes=start-end returns the exact slice plus range metadata", async () => {
    const body = Buffer.from("0123456789abcdef");
    answer = { kind: "ok", body };
    const grant = makeGrant();
    const descriptor = makeDescriptor(body);
    const result = await fetchArtifactRangeBytes(grant, descriptor, { start: 4, end: 9 });
    expect(result.start).toBe(4);
    expect(result.end).toBe(9);
    expect(result.total).toBe(16);
    expect(result.data.equals(body.subarray(4, 10))).toBe(true);
    const req = requests[requests.length - 1];
    expect(req?.range).toBe("bytes=4-9");
  });

  test("206 for bytes=start- and bytes=-suffix (suffix clamps to the whole artifact)", async () => {
    const body = Buffer.from("0123456789abcdef");
    answer = { kind: "ok", body };
    const grant = makeGrant();
    const descriptor = makeDescriptor(body);
    const tail = await fetchArtifactRangeBytes(grant, descriptor, { start: 12 });
    expect(tail.data.equals(body.subarray(12))).toBe(true);
    expect(tail).toMatchObject({ start: 12, end: 15, total: 16 });
    const suffix = await fetchArtifactRangeBytes(grant, descriptor, { suffix: 4 });
    expect(suffix.data.equals(body.subarray(12))).toBe(true);
    const whole = await fetchArtifactRangeBytes(grant, descriptor, { suffix: 9999 });
    expect(whole).toMatchObject({ start: 0, end: 15, total: 16 });
    expect(whole.data.equals(body)).toBe(true);
  });

  test("a whole-artifact range over 206 verifies the sha256; a wrong sha fails closed", async () => {
    const body = Buffer.from("0123456789abcdef");
    answer = { kind: "ok", body };
    const grant = makeGrant();
    const ok = await fetchArtifactRangeBytes(grant, makeDescriptor(body), { start: 0 });
    expect(ok.data.equals(body)).toBe(true);
    answer = { kind: "ok", body };
    const bad = await fetchArtifactRangeBytes(
      grant,
      makeDescriptor(body, { sha256: "0".repeat(64) }),
      { start: 0 },
    ).catch((e: unknown) => e);
    expect(bad).toBeInstanceOf(FetchArtifactError);
    expect((bad as FetchArtifactError).code).toBe("sha_mismatch");
  });

  test("a partial range cannot verify the whole-artifact sha — descriptor + framing are validated instead", async () => {
    const body = Buffer.from("0123456789abcdef");
    answer = { kind: "ok", body };
    const grant = makeGrant();
    // Wrong sha in the descriptor: a PARTIAL range does not check it (the
    // bytes are not the whole artifact), but Content-Range/length/mime are.
    const result = await fetchArtifactRangeBytes(
      grant,
      makeDescriptor(body, { sha256: "0".repeat(64) }),
      { start: 0, end: 3 },
    );
    expect(result.data.equals(body.subarray(0, 4))).toBe(true);
    expect(result.total).toBe(16);
  });

  test("a 200 answer to a Range request is sha-verified whole and sliced locally", async () => {
    const body = Buffer.from("0123456789abcdef");
    answer = { kind: "ok", body, ignoreRange: true };
    const grant = makeGrant();
    const descriptor = makeDescriptor(body);
    const result = await fetchArtifactRangeBytes(grant, descriptor, { start: 4, end: 9 });
    expect(result.data.equals(body.subarray(4, 10))).toBe(true);
    expect(result).toMatchObject({ start: 4, end: 9, total: 16 });
  });

  test("a 200 answer to a Range request still verifies the whole-artifact sha (wrong sha fails)", async () => {
    // The 200 path ALWAYS verifies the sha (unlike a partial 206) — a server
    // that ignores the Range cannot smuggle unverified bytes through.
    const body = Buffer.from("0123456789abcdef");
    answer = { kind: "ok", body, ignoreRange: true };
    const err = await fetchArtifactRangeBytes(
      makeGrant(),
      makeDescriptor(body, { sha256: "0".repeat(64) }),
      { start: 4, end: 9 },
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect((err as FetchArtifactError).code).toBe("sha_mismatch");
  });

  test("hostile 206 answers fail closed on Content-Range, Content-Length, MIME and cap", async () => {
    const body = Buffer.from("0123456789abcdef");
    const grant = makeGrant();
    const descriptor = makeDescriptor(body);
    const range = { start: 4, end: 9 };

    // Malformed Content-Range header (fails the wire DTO).
    answer = { kind: "ok", body, contentRangeOverride: "bytes garbage" };
    let err = await fetchArtifactRangeBytes(grant, descriptor, range).catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("bad_content_range");

    // Well-formed but mismatched Content-Range (wrong start/end/total).
    for (const contentRangeOverride of [
      "bytes 0-15/16", // wrong start/end
      "bytes 4-9/99", // wrong total
      "bytes 5-9/16", // off-by-one start
    ]) {
      answer = { kind: "ok", body, contentRangeOverride };
      err = await fetchArtifactRangeBytes(grant, descriptor, range).catch((e: unknown) => e);
      expect((err as FetchArtifactError).code).toBe("bad_content_range");
      expect((err as FetchArtifactError).httpStatus).toBe(206);
    }

    // Content-Length that does not match the resolved slice length.
    answer = { kind: "ok", body, rangeContentLengthOverride: "999" };
    err = await fetchArtifactRangeBytes(grant, descriptor, range).catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("bad_content_length");

    // Wrong MIME on the partial answer.
    answer = { kind: "ok", body, mimeOverride: "text/html" };
    err = await fetchArtifactRangeBytes(grant, descriptor, range).catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("bad_mime");

    // Body exceeding the declared range length: the parser may surface the
    // trailing bytes as a transport error before the byte cap fires — either
    // way it is a structured failure, never a slice returned as success.
    answer = {
      kind: "ok",
      body,
      rangeContentLengthOverride: "6",
      rangeBodyOverride: Buffer.alloc(64, 0x61),
    };
    err = await fetchArtifactRangeBytes(grant, descriptor, range).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect(["oversize", "transport"]).toContain((err as FetchArtifactError).code);
    expect((err as Error).message).not.toContain("aaaa");
  });

  test("an end-only range spec is rejected before dialing (start-or-suffix wording)", async () => {
    // Pins the live no-dial guard: {end} without start never reaches
    // formatMediaRangeHeader (which would read it as bytes=0- and dial).
    answer = { kind: "ok", body: Buffer.from("0123456789") };
    const before = requests.length;
    const err = await fetchArtifactRangeBytes(
      makeGrant(),
      makeDescriptor(Buffer.from("0123456789")),
      { end: 1 },
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect((err as FetchArtifactError).code).toBe("bad_descriptor");
    expect((err as Error).message).toContain("range spec needs start or suffix");
    expect(requests.length).toBe(before);
  });

  test("416 unsatisfiable/multi answers map to range_not_satisfiable", async () => {
    const body = Buffer.from("0123456789abcdef");
    answer = { kind: "ok", body };
    const grant = makeGrant();
    const descriptor = makeDescriptor(body);
    const unsat = await fetchArtifactRangeBytes(grant, descriptor, { start: 16 }).catch(
      (e: unknown) => e,
    );
    expect(unsat).toBeInstanceOf(FetchArtifactError);
    expect((unsat as FetchArtifactError).code).toBe("range_not_satisfiable");
    expect((unsat as FetchArtifactError).httpStatus).toBe(416);
    // (Multi-range is rejected 416 server-side; the spec DTO can never build
    // a comma header, so it is covered by the navigator-side tests.)
  });

  test("an unsatisfiable spec fails locally BEFORE dialing (no socket)", async () => {
    answer = { kind: "ok", body: Buffer.from("0123456789") };
    const before = requests.length;
    const err = await fetchArtifactRangeBytes(
      makeGrant(),
      makeDescriptor(Buffer.from("0123456789")),
      {
        start: 10,
      },
    ).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect((err as FetchArtifactError).code).toBe("range_not_satisfiable");
    expect((err as FetchArtifactError).httpStatus).toBe(416);
    expect(requests.length).toBe(before);
  });

  test("malformed range specs fail closed as bad_descriptor without dialing", async () => {
    answer = { kind: "ok", body: Buffer.from("0123456789") };
    const descriptor = makeDescriptor(Buffer.from("0123456789"));
    for (const spec of [{ start: 5, end: 2 }, { suffix: 1, start: 0 }, {}, { start: -1 }]) {
      const before = requests.length;
      const err = await fetchArtifactRangeBytes(makeGrant(), descriptor, spec).catch(
        (e: unknown) => e,
      );
      expect(err).toBeInstanceOf(FetchArtifactError);
      expect((err as FetchArtifactError).code).toBe("bad_descriptor");
      expect(requests.length).toBe(before);
    }
  });

  test("video/webm descriptors use the 20 MiB per-MIME cap by default (images stay 2 MiB)", async () => {
    const video = Buffer.alloc(1024, 3);
    answer = { kind: "ok", body: video, mimeOverride: "video/webm" };
    const videoDescriptor = makeDescriptor(video, { mimeType: "video/webm" });
    const bytes = await fetchArtifactBytes(makeGrant(), videoDescriptor);
    expect(bytes.equals(video)).toBe(true);
    // An image descriptor over 2 MiB is refused by default.
    answer = { kind: "ok", body: Buffer.from("x") };
    const bigImage = makeDescriptor(Buffer.from("x"), { byteLength: 3 * 1024 * 1024 });
    const err = await fetchArtifactBytes(makeGrant(), bigImage).catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("oversize");
  });

  test("application/octet-stream download descriptors fetch end-to-end under the 20 MiB cap", async () => {
    // Navigator file download support: a download artifact is stored and
    // served as application/octet-stream; the exclave fetches it over the
    // same direct :9444 media path with sha256 verification.
    const body = Buffer.from("downloaded-file-bytes-\x00\xff");
    answer = { kind: "ok", body, mimeOverride: "application/octet-stream" };
    const descriptor = makeDescriptor(body, { mimeType: "application/octet-stream" });
    const bytes = await fetchArtifactBytes(makeGrant(), descriptor);
    expect(bytes.equals(body)).toBe(true);
    const req = requests[requests.length - 1];
    expect(req?.path).toBe(mediaArtifactPath(descriptor.artifactId));

    // Unlike an image (2 MiB per-MIME cap), a download descriptor over 2 MiB
    // passes the cap checks and reaches the dial (it fails later on the
    // scripted content-length mismatch, not on oversize/bad_descriptor).
    answer = { kind: "ok", body: Buffer.from("x") };
    const midDownload = makeDescriptor(Buffer.from("x"), {
      mimeType: "application/octet-stream",
      byteLength: 3 * 1024 * 1024,
    });
    const midErr = await fetchArtifactBytes(makeGrant(), midDownload).catch((e: unknown) => e);
    expect((midErr as FetchArtifactError).code).toBe("bad_content_length");

    // Over the 20 MiB download cap the descriptor is refused BEFORE dialing
    // (the shared DTO bounds byteLength by the largest per-artifact cap).
    const before = requests.length;
    const hugeDownload = makeDescriptor(Buffer.from("x"), {
      mimeType: "application/octet-stream",
      byteLength: 21 * 1024 * 1024,
    });
    const err = await fetchArtifactBytes(makeGrant(), hugeDownload).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect((err as FetchArtifactError).code).toBe("bad_descriptor");
    expect(requests.length).toBe(before);
  });
});

describe("EgressManager.fetchArtifactRange", () => {
  test("fetches a range through the manager's own pinned dial", async () => {
    const body = Buffer.from("0123456789abcdef");
    answer = { kind: "ok", body };
    const manager = new EgressManager({ grant: makeGrant(), poolSize: 1 });
    try {
      const result = await manager.fetchArtifactRange(makeDescriptor(body), { suffix: 4 });
      expect(result.data.equals(body.subarray(12))).toBe(true);
      expect(result).toMatchObject({ start: 12, end: 15, total: 16 });
    } finally {
      manager.stop();
    }
  });

  test("a fatal 410 on a range fetch stops the manager", async () => {
    answer = { kind: "error", status: 410, code: "revoked" };
    const manager = new EgressManager({ grant: makeGrant(), poolSize: 1 });
    const err = await manager
      .fetchArtifactRange(makeDescriptor(Buffer.from("0123456789")), { start: 0, end: 1 })
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(FetchArtifactError);
    expect((err as FetchArtifactError).code).toBe("revoked");
    expect(manager.isStopped).toBe(true);
  });

  test("a stopped manager refuses range fetches without dialing", async () => {
    answer = { kind: "ok", body: Buffer.from("0123456789") };
    const manager = new EgressManager({ grant: makeGrant(), poolSize: 1 });
    manager.stop();
    const before = requests.length;
    const err = await manager
      .fetchArtifactRange(makeDescriptor(Buffer.from("0123456789")), { start: 0 })
      .catch((e: unknown) => e);
    expect((err as FetchArtifactError).code).toBe("stopped");
    expect(requests.length).toBe(before);
  });
});
