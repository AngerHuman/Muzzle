/**
 * HITP Phase 1 PR 4: NavigatorClient.liveFrame unit tests against a crafted
 * local control-API stub — the three answer shapes (binary frame with
 * X-Frame-* headers, unchanged JSON, suppressed JSON), the malformed-answer
 * branches (bad/missing headers, malformed unchanged/suppressed JSON,
 * unknown kind, non-JSON body), the oversized-frame bound (declared
 * content-length precheck AND the streamed running byte cap), structured
 * error-status mapping, and request-side DTO validation.
 */
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import net from "node:net";
import { NavigatorClient, NavigatorError } from "../src/features/browser/navigator-client";

const TOKEN = "live-frame-test-token";
const SESSION = "bs_liveframe00000000000000000001";
const SHA = "a".repeat(64);
const JPEG = new TextEncoder().encode("jpeg-bytes");
/** The client's binary bound (8 MiB) — mirrored here for the oversized tests. */
const MAX_BYTES = 8 * 1024 * 1024;

type Responder = (req: Request) => Response | Promise<Response>;

let responder: Responder = () => new Response("unset", { status: 500 });
let lastRequestBody: unknown = null;
let server: ReturnType<typeof Bun.serve>;
let client: NavigatorClient;

beforeAll(() => {
  server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(req) {
      if (req.headers.get("authorization") !== `Bearer ${TOKEN}`) {
        return Response.json({ error: "unauthorized" }, { status: 401 });
      }
      lastRequestBody = await req.json().catch(() => null);
      return responder(req);
    },
  });
  client = new NavigatorClient(`http://127.0.0.1:${server.port}`, TOKEN, 5_000, {
    allowInsecure: true,
  });
});

afterAll(() => {
  server.stop(true);
});

async function expectNavError(
  promise: Promise<unknown>,
  code: string,
  status?: number,
): Promise<NavigatorError> {
  try {
    await promise;
  } catch (error) {
    expect(error).toBeInstanceOf(NavigatorError);
    const navError = error as NavigatorError;
    expect(navError.code).toBe(code);
    if (status !== undefined) expect(navError.status).toBe(status);
    return navError;
  }
  throw new Error(`expected a NavigatorError with code ${code}`);
}

function frameResponse(headers: Record<string, string>, body: Uint8Array = JPEG): Response {
  return new Response(body, {
    status: 200,
    headers: { "content-type": "image/jpeg", ...headers },
  });
}

const GOOD_HEADERS = {
  "x-frame-sha256": SHA,
  "x-frame-width": "800",
  "x-frame-height": "600",
};

describe("NavigatorClient.liveFrame: answer shapes", () => {
  test("a well-formed binary frame parses bytes and X-Frame-* headers", async () => {
    responder = () => frameResponse(GOOD_HEADERS);
    const result = await client.liveFrame(SESSION, { quality: 65 });
    expect(result.kind).toBe("frame");
    if (result.kind !== "frame") return;
    expect(new TextDecoder().decode(result.jpeg)).toBe("jpeg-bytes");
    expect(result.sha256).toBe(SHA);
    expect(result.width).toBe(800);
    expect(result.height).toBe(600);
    // The request rode the wire with the DTO-validated fields.
    expect(lastRequestBody).toEqual({ quality: 65 });
  });

  test("a well-formed unchanged answer parses", async () => {
    responder = () => Response.json({ kind: "unchanged", sha256: SHA, width: 800, height: 600 });
    const result = await client.liveFrame(SESSION, { lastSha256: SHA });
    expect(result).toEqual({ kind: "unchanged", sha256: SHA, width: 800, height: 600 });
    expect(lastRequestBody).toEqual({ lastSha256: SHA });
  });

  test("a well-formed suppressed answer parses", async () => {
    responder = () => Response.json({ kind: "suppressed", reason: "sensitive" });
    const result = await client.liveFrame(SESSION, {});
    expect(result).toEqual({ kind: "suppressed", reason: "sensitive" });
  });

  test("an error status carries the navigator's structured code", async () => {
    responder = () => Response.json({ error: "unknown_session" }, { status: 404 });
    const error = await expectNavError(client.liveFrame(SESSION, {}), "unknown_session", 404);
    expect(error.message).not.toContain("unknown_session");
  });
});

describe("NavigatorClient.liveFrame: malformed answers fail closed", () => {
  test("a malformed X-Frame-Sha256 header is refused", async () => {
    responder = () => frameResponse({ ...GOOD_HEADERS, "x-frame-sha256": "not-hex" });
    await expectNavError(client.liveFrame(SESSION, {}), "malformed_response", 502);
  });

  test("a zero X-Frame-Width header is refused", async () => {
    responder = () => frameResponse({ ...GOOD_HEADERS, "x-frame-width": "0" });
    await expectNavError(client.liveFrame(SESSION, {}), "malformed_response", 502);
  });

  test("missing X-Frame-* headers are refused", async () => {
    responder = () => frameResponse({});
    await expectNavError(client.liveFrame(SESSION, {}), "malformed_response", 502);
  });

  test("a malformed unchanged JSON answer is refused", async () => {
    responder = () => Response.json({ kind: "unchanged", sha256: "xyz", width: 800, height: 600 });
    await expectNavError(client.liveFrame(SESSION, {}), "malformed_response", 502);
  });

  test("a malformed suppressed JSON answer is refused", async () => {
    responder = () => Response.json({ kind: "suppressed", reason: "bogus" });
    await expectNavError(client.liveFrame(SESSION, {}), "malformed_response", 502);
  });

  test("an unknown answer kind is refused", async () => {
    responder = () => Response.json({ kind: "something-else" });
    await expectNavError(client.liveFrame(SESSION, {}), "malformed_response", 502);
  });

  test("a non-JSON 200 body is refused", async () => {
    responder = () =>
      new Response("<html>not json</html>", {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    await expectNavError(client.liveFrame(SESSION, {}), "malformed_response", 502);
  });
});

describe("NavigatorClient.liveFrame: the oversized bound", () => {
  test("a declared content-length over the cap is refused before buffering", async () => {
    // Bun.serve recomputes content-length from the body, so the lying
    // declared length needs a raw socket server that writes the response
    // headers by hand.
    const raw = net.createServer((socket) => {
      socket.on("data", () => {
        socket.end(
          "HTTP/1.1 200 OK\r\n" +
            "content-type: image/jpeg\r\n" +
            `content-length: ${MAX_BYTES + 1}\r\n` +
            `x-frame-sha256: ${SHA}\r\n` +
            "x-frame-width: 800\r\n" +
            "x-frame-height: 600\r\n" +
            "connection: close\r\n\r\n" +
            "tiny",
        );
      });
    });
    await new Promise<void>((resolve) => raw.listen(0, "127.0.0.1", resolve));
    try {
      const address = raw.address();
      if (address === null || typeof address === "string") {
        throw new Error("raw server did not bind a port");
      }
      const rawClient = new NavigatorClient(`http://127.0.0.1:${address.port}`, TOKEN, 5_000, {
        allowInsecure: true,
      });
      await expectNavError(rawClient.liveFrame(SESSION, {}), "malformed_response", 502);
    } finally {
      raw.close();
    }
  });

  test("a streamed body over the cap is cancelled mid-read (lying/missing length)", async () => {
    // A chunked stream (no content-length) that exceeds the cap: the running
    // byte cap must cancel the read instead of buffering it all.
    const total = MAX_BYTES + 1;
    const chunk = new Uint8Array(1024 * 1024).fill(7);
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        let sent = 0;
        while (sent < total) {
          const size = Math.min(chunk.byteLength, total - sent);
          controller.enqueue(chunk.subarray(0, size));
          sent += size;
        }
        controller.close();
      },
    });
    responder = () =>
      new Response(stream, {
        status: 200,
        headers: { "content-type": "image/jpeg", ...GOOD_HEADERS },
      });
    await expectNavError(client.liveFrame(SESSION, {}), "malformed_response", 502);
  });

  test("a frame exactly at the cap is accepted", async () => {
    const body = new Uint8Array(MAX_BYTES).fill(3);
    responder = () => frameResponse(GOOD_HEADERS, body);
    const result = await client.liveFrame(SESSION, {});
    expect(result.kind).toBe("frame");
    if (result.kind === "frame") expect(result.jpeg.byteLength).toBe(MAX_BYTES);
  });
});

describe("NavigatorClient.liveFrame: request validation", () => {
  test("a malformed session id fails before any fetch", async () => {
    let reached = false;
    responder = () => {
      reached = true;
      return frameResponse(GOOD_HEADERS);
    };
    await expectNavError(client.liveFrame("..", {}), "bad_request");
    expect(reached).toBe(false);
  });

  test("an out-of-range quality fails before any fetch", async () => {
    let reached = false;
    responder = () => {
      reached = true;
      return frameResponse(GOOD_HEADERS);
    };
    await expectNavError(client.liveFrame(SESSION, { quality: 999 }), "bad_request");
    expect(reached).toBe(false);
  });

  test("a malformed lastSha256 fails before any fetch", async () => {
    let reached = false;
    responder = () => {
      reached = true;
      return frameResponse(GOOD_HEADERS);
    };
    await expectNavError(client.liveFrame(SESSION, { lastSha256: "xyz" }), "bad_request");
    expect(reached).toBe(false);
  });
});
