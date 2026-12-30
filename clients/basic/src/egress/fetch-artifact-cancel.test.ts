import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import net from "node:net";
import type tls from "node:tls";
import type { EgressGrant, MediaArtifactDescriptor } from "@muzzle/protocol/egress-policy";
import { EgressManager, FetchArtifactError, fetchArtifactBytes } from "./manager";

/**
 * T21: `EgressManager.fetchArtifact` / `fetchArtifactBytes` accept an
 * AbortSignal — a pre-aborted signal fails BEFORE any dial, an abort during
 * the dial destroys the late socket, and an abort during the in-flight
 * request cancels the fetch with a structured "aborted" FetchArtifactError
 * (never a fatal verdict, so the pool stays up).
 *
 * The fake ingress is a plain loopback TCP server (the dial seam hands the
 * connected socket to the HTTP layer, so no TLS handshake is needed): it
 * parses the request head and then HOLDS the response, which is what makes
 * the in-flight abort observable.
 */

const SESSION_ID = "bs_fetch-cancel-1";
const EXCLAVE_ID = "ex_fetch-cancel-1";
const TOKEN = "e".repeat(64);
const HUB_BOOT_ID = "123e4567-e89b-42d3-a456-426614174000";

let server: net.Server;
let port: number;
/** Every request head the fake ingress parsed (metadata only). */
const requests: string[] = [];
/** Connections the fake ingress saw close. */
let closedConnections = 0;

beforeAll(async () => {
  server = net.createServer((sock) => {
    sock.on("error", () => {});
    sock.on("close", () => {
      closedConnections += 1;
    });
    let buf = Buffer.alloc(0);
    sock.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) return;
      requests.push(buf.subarray(0, idx).toString("latin1"));
      // HOLD the response: no answer is ever written, so the client-side
      // fetch stays in flight until it is aborted (or times out).
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as { port: number }).port;
});

afterAll(() => {
  server.close();
});

function makeGrant(): EgressGrant {
  return {
    sessionId: SESSION_ID,
    exclaveId: EXCLAVE_ID,
    token: TOKEN,
    grantExpiresAt: Date.now() + 3_600_000,
    hubBootId: HUB_BOOT_ID,
    ingressHost: "127.0.0.1",
    ingressPort: port,
    ingressSpkiPins: [],
    allowedPorts: [443],
  };
}

function makeDescriptor(): MediaArtifactDescriptor {
  const body = Buffer.from("fake-jpeg-payload");
  return {
    artifactId: "f".repeat(32),
    mimeType: "image/jpeg",
    byteLength: body.length,
    sha256: createHash("sha256").update(body).digest("hex"),
    expiresAt: Date.now() + 300_000,
  };
}

/**
 * The dial test seam: a plain loopback socket, counted per call. Resolves
 * once the connection is established (the real pinned-TLS dial likewise
 * resolves only after its handshake), so a late destroy is observable by
 * the fake ingress.
 */
function makeDial(counter: { dials: number }, delayMs = 0) {
  return async (_grant: EgressGrant): Promise<tls.TLSSocket> => {
    counter.dials += 1;
    if (delayMs > 0) await Bun.sleep(delayMs);
    return await new Promise<tls.TLSSocket>((resolve, reject) => {
      const sock = net.connect(port, "127.0.0.1", () => {
        resolve(sock as unknown as tls.TLSSocket);
      });
      sock.once("error", reject);
    });
  };
}

/** Waits until `predicate` holds (poll loop with a deadline). */
async function waitFor(predicate: () => boolean, deadlineMs: number): Promise<void> {
  const deadline = Date.now() + deadlineMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await Bun.sleep(25);
  }
  throw new Error("waitFor timed out");
}

async function expectAborted(promise: Promise<unknown>): Promise<void> {
  try {
    await promise;
    throw new Error("expected the fetch to reject");
  } catch (error) {
    expect(error).toBeInstanceOf(FetchArtifactError);
    expect((error as FetchArtifactError).code).toBe("aborted");
  }
}

describe("fetchArtifact abort signal (T21)", () => {
  test("a pre-aborted signal fails before any dial", async () => {
    const counter = { dials: 0 };
    const controller = new AbortController();
    controller.abort();

    await expectAborted(
      fetchArtifactBytes(makeGrant(), makeDescriptor(), {
        dialIngress: makeDial(counter),
        signal: controller.signal,
        timeoutMs: 5_000,
      }),
    );
    expect(counter.dials).toBe(0);
  });

  test("an abort during the dial rejects and destroys the late socket", async () => {
    const counter = { dials: 0 };
    const closedBefore = closedConnections;
    const controller = new AbortController();

    const pending = fetchArtifactBytes(makeGrant(), makeDescriptor(), {
      dialIngress: makeDial(counter, 300),
      signal: controller.signal,
      timeoutMs: 5_000,
    });
    await Bun.sleep(50);
    controller.abort();

    await expectAborted(pending);
    expect(counter.dials).toBe(1);
    // The dial still completed in the background: its socket was destroyed,
    // so the fake ingress saw the connection close without a request.
    await waitFor(() => closedConnections > closedBefore, 5_000);
    expect(requests).toHaveLength(0);
  }, 15_000);

  test("an abort during the in-flight request cancels the fetch", async () => {
    const counter = { dials: 0 };
    const requestsBefore = requests.length;
    const closedBefore = closedConnections;
    const controller = new AbortController();

    const pending = fetchArtifactBytes(makeGrant(), makeDescriptor(), {
      dialIngress: makeDial(counter),
      signal: controller.signal,
      timeoutMs: 30_000,
    });

    // The request head reached the ingress and the response is being held.
    await waitFor(() => requests.length > requestsBefore, 5_000);
    controller.abort();

    await expectAborted(pending);
    // The cancelled fetch tore the connection down on both ends.
    await waitFor(() => closedConnections > closedBefore, 5_000);
  });

  test("EgressManager.fetchArtifact forwards the signal and stays up (not a fatal verdict)", async () => {
    const counter = { dials: 0 };
    const manager = new EgressManager({
      grant: makeGrant(),
      dialIngress: makeDial(counter),
    });
    try {
      const controller = new AbortController();
      const requestsBefore = requests.length;

      const pending = manager.fetchArtifact(makeDescriptor(), {
        signal: controller.signal,
        timeoutMs: 30_000,
      });
      await waitFor(() => requests.length > requestsBefore, 5_000);
      controller.abort();

      await expectAborted(pending);
      // "aborted" is a caller cancellation, not a session verdict: the
      // manager (and its pool) must not stop.
      expect(manager.isStopped).toBe(false);

      // A pre-aborted signal through the manager also never dials.
      const dialsBefore = counter.dials;
      const preAborted = new AbortController();
      preAborted.abort();
      await expectAborted(
        manager.fetchArtifact(makeDescriptor(), { signal: preAborted.signal, timeoutMs: 5_000 }),
      );
      expect(counter.dials).toBe(dialsBefore);
    } finally {
      manager.stop("test_done");
    }
  });
});
