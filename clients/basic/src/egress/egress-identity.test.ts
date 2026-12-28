/**
 * Unit tests for the 0.9.18 exclave egress-identity worker
 * (clients/basic/src/egress/egress-identity.ts) against a LOOPBACK TLS
 * server and an injected fake dial — no third-party sites, no external
 * network. The real TLS + HTTP/1.1 stack runs end to end: the fake dial
 * returns a raw TCP socket to the loopback server and the worker upgrades it
 * with tls.connect (SNI + WebPKI hostname verification against the injected
 * test CA), then issues the bounded GET.
 *
 * Covered: ready resolution, dial port/timeout override, TLS hostname
 * verification, redirect/content-type/body-cap/DTO failover, refresh failure
 * keeps last-known, IP-unchanged skip, IPv4-mapped IPv6 normalization,
 * backoff, single-flight wait, per-caller timeout, late completion, abort,
 * teardown (no new probe after stop) and the no-raw-IP logging rule.
 */
import { afterAll, afterEach, beforeAll, describe, expect, test } from "bun:test";
import net from "node:net";
import tls from "node:tls";
import { createSelfSignedEd25519Cert } from "@muzzle/protocol/x509";
import { EgressIdentityWorker, localeForCountry, normalizeIp } from "./egress-identity";

// ---------------------------------------------------------------------------
// Loopback TLS geo server
// ---------------------------------------------------------------------------

const { certPem, keyPem } = createSelfSignedEd25519Cert({
  cn: "geo.test",
  days: 1,
  sans: ["DNS:geo.test"],
});

/** The canned geo answer the "/ok" path serves (mutable per test). */
let geoAnswer = {
  ip: "203.0.113.7",
  timezone: "Europe/Warsaw",
  country_code: "PL",
};

let server: tls.Server;
let serverPort = 0;
/** Distinctive IP used by the no-raw-IP logging test. */
const CANARY_IP = "203.0.113.99";
/**
 * When true, the "/ok" path holds the request open instead of answering —
 * used to park a scheduled REFRESH in flight while asserting the ready
 * cache still answers waits immediately.
 */
let holdOkRequests = false;
/** Plain TCP server that accepts and never speaks TLS (hangs the handshake). */
let hangServer: net.Server;
let hangServerPort = 0;

function httpResponse(
  status: number,
  contentType: string,
  body: string,
  extraHeaders = "",
): string {
  return (
    `HTTP/1.1 ${status} ${status === 200 ? "OK" : "Found"}\r\n` +
    `Content-Type: ${contentType}\r\n` +
    `Content-Length: ${Buffer.byteLength(body)}\r\n` +
    extraHeaders +
    "Connection: close\r\n\r\n" +
    body
  );
}

beforeAll(async () => {
  server = tls.createServer({ cert: certPem, key: keyPem }, (sock) => {
    sock.once("data", (chunk) => {
      const firstLine = chunk.toString("utf8").split("\r\n")[0] ?? "";
      const path = firstLine.split(" ")[1] ?? "/";
      switch (path) {
        case "/ok": {
          if (holdOkRequests) break; // parked refresh: never answer
          sock.end(httpResponse(200, "application/json", JSON.stringify(geoAnswer)));
          break;
        }
        case "/ok-canary": {
          sock.end(
            httpResponse(200, "application/json", JSON.stringify({ ...geoAnswer, ip: CANARY_IP })),
          );
          break;
        }
        case "/redirect": {
          sock.end(
            httpResponse(302, "text/plain", "", "Location: https://evil.example/collect\r\n"),
          );
          break;
        }
        case "/text": {
          sock.end(httpResponse(200, "text/html", "<html>not json</html>"));
          break;
        }
        case "/big": {
          const big = JSON.stringify({ ...geoAnswer, padding: "x".repeat(200_000) });
          sock.end(httpResponse(200, "application/json", big));
          break;
        }
        case "/badshape": {
          sock.end(
            httpResponse(
              200,
              "application/json",
              JSON.stringify({ ip: "203.0.113.7", timezone: "Mars/Olympus", country_code: "PL" }),
            ),
          );
          break;
        }
        case "/notjson": {
          sock.end(httpResponse(200, "application/json", "this is not json"));
          break;
        }
        case "/slow": {
          // Answer after 400ms — longer than the small probe budgets used in
          // the timeout tests, shorter than the default 4s budget.
          setTimeout(() => {
            try {
              sock.end(httpResponse(200, "application/json", JSON.stringify(geoAnswer)));
            } catch {
              // Best-effort: the client may have gone away.
            }
          }, 400);
          break;
        }
        default: {
          // "/hold" and anything unknown: never answer — the client-side
          // budget/teardown must end it.
          break;
        }
      }
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  serverPort = typeof address === "object" && address !== null ? address.port : 0;
  // Plain TCP server that accepts the connection and never completes a TLS
  // handshake — parks the worker in the connectTls stage.
  hangServer = net.createServer(() => {
    // Accept and hold: no TLS bytes ever flow.
  });
  await new Promise<void>((resolve) => hangServer.listen(0, "127.0.0.1", resolve));
  const hangAddress = hangServer.address();
  hangServerPort = typeof hangAddress === "object" && hangAddress !== null ? hangAddress.port : 0;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
  await new Promise<void>((resolve) => hangServer.close(() => resolve()));
});

// ---------------------------------------------------------------------------
// Fake dial + helpers
// ---------------------------------------------------------------------------

interface DialCall {
  host: string;
  port: number;
  dialTimeoutMs: number;
  at: number;
}

const workers: EgressIdentityWorker[] = [];

afterEach(() => {
  for (const worker of workers) worker.stop("test-cleanup");
  workers.length = 0;
  geoAnswer = { ip: "203.0.113.7", timezone: "Europe/Warsaw", country_code: "PL" };
  holdOkRequests = false;
});

/** A fake policy dialer: any host resolves to the loopback TLS server. */
function makeFakeDial(calls: DialCall[]) {
  return (host: string, port: number, dialTimeoutMs: number): Promise<net.Socket> => {
    calls.push({ host, port, dialTimeoutMs, at: Date.now() });
    return new Promise((resolve, reject) => {
      const sock = net.connect({ host: "127.0.0.1", port: serverPort });
      sock.once("connect", () => resolve(sock));
      sock.once("error", reject);
    });
  };
}

function makeWorker(
  calls: DialCall[],
  overrides: Partial<ConstructorParameters<typeof EgressIdentityWorker>[0]> = {},
  logs: string[] = [],
): EgressIdentityWorker {
  const worker = new EgressIdentityWorker({
    dial: makeFakeDial(calls),
    endpoints: [
      { host: "geo.test", path: "/ok" },
      { host: "geo.test", path: "/ok" },
    ],
    tlsCa: certPem,
    log: (message) => logs.push(message),
    random: () => 0,
    ...overrides,
  });
  workers.push(worker);
  return worker;
}

async function waitFor(cond: () => boolean, timeoutMs = 5000, what = "condition"): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!cond()) {
    if (Date.now() > deadline) throw new Error(`waitFor timed out: ${what}`);
    await Bun.sleep(5);
  }
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

describe("egress-identity helpers", () => {
  test("normalizeIp collapses IPv4-mapped IPv6 to the dotted quad", () => {
    expect(normalizeIp("::ffff:192.0.2.1")).toBe("192.0.2.1");
    expect(normalizeIp("::FFFF:192.0.2.1")).toBe("192.0.2.1");
    expect(normalizeIp("192.0.2.1")).toBe("192.0.2.1");
    expect(normalizeIp("2a02:a312:c280:4c00:a21e:bff:fe15:c70c")).toBe(
      "2a02:a312:c280:4c00:a21e:bff:fe15:c70c",
    );
    expect(normalizeIp("::1")).toBe("::1");
  });

  test("localeForCountry maps curated countries and leaves others unmapped", () => {
    expect(localeForCountry("PL")).toBe("pl-PL");
    expect(localeForCountry("pl")).toBe("pl-PL");
    expect(localeForCountry("US")).toBe("en-US");
    expect(localeForCountry("DE")).toBe("de-DE");
    expect(localeForCountry("AQ")).toBeUndefined();
    expect(localeForCountry("ZZ")).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// Probe mechanics over the loopback TLS server
// ---------------------------------------------------------------------------

describe("egress-identity probe (loopback TLS + fake dial)", () => {
  test("resolves locale/timezone from the geo-JSON answer via the country table", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls);
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "initial resolution");
    expect(worker.currentState).toBe("ready");
    expect(worker.currentIdentity()).toEqual({
      locale: "pl-PL",
      timezone: "Europe/Warsaw",
    });
    worker.stop();
  });

  test("dials port 443 with the per-attempt dial timeout override (not the 10s default)", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls);
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "initial resolution");
    expect(calls.length).toBeGreaterThan(0);
    for (const call of calls) {
      expect(call.port).toBe(443);
      expect(call.host).toBe("geo.test");
      expect(call.dialTimeoutMs).toBeLessThanOrEqual(1500);
      expect(call.dialTimeoutMs).toBeGreaterThan(0);
    }
    worker.stop();
  });

  test("TLS hostname verification is real: a cert for another hostname fails the probe", async () => {
    const calls: DialCall[] = [];
    // The loopback server presents a cert for geo.test; an endpoint named
    // other.test must fail WebPKI hostname verification (rejectUnauthorized).
    const worker = makeWorker(calls, {
      endpoints: [{ host: "other.test", path: "/ok" }],
    });
    worker.start();
    await waitFor(() => worker.currentState === "failed", 5000, "failed state");
    expect(worker.currentIdentity()).toBeNull();
    // waitForIdentity answers the fallback immediately (no probe in flight).
    expect(await worker.waitForIdentity(50)).toBeNull();
    worker.stop();
  });

  test("a redirect answer is NOT followed — the attempt fails over to the next endpoint", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [
        { host: "geo.test", path: "/redirect" },
        { host: "geo.test", path: "/ok" },
      ],
    });
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "failover resolution");
    expect(worker.currentIdentity()).toEqual({
      locale: "pl-PL",
      timezone: "Europe/Warsaw",
    });
    // Both endpoints were tried, in order, inside the one probe.
    expect(calls.map((c) => c.host)).toEqual(["geo.test", "geo.test"]);
    worker.stop();
  });

  test("a non-JSON content-type fails the attempt and fails over", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [
        { host: "geo.test", path: "/text" },
        { host: "geo.test", path: "/ok" },
      ],
    });
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "failover resolution");
    expect(calls).toHaveLength(2);
    worker.stop();
  });

  test("the hard body cap fails the attempt and fails over", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [
        { host: "geo.test", path: "/big" },
        { host: "geo.test", path: "/ok" },
      ],
      bodyCapBytes: 1024,
    });
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "failover resolution");
    expect(calls).toHaveLength(2);
    worker.stop();
  });

  test("a geo answer that fails DTO validation fails the attempt and fails over", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [
        { host: "geo.test", path: "/badshape" },
        { host: "geo.test", path: "/notjson" },
        { host: "geo.test", path: "/ok" },
      ],
    });
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "failover resolution");
    expect(calls).toHaveLength(3);
    worker.stop();
  });

  test("all endpoints failing leaves the worker failed with no identity", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [
        { host: "geo.test", path: "/redirect" },
        { host: "geo.test", path: "/text" },
      ],
      backoffBaseMs: 60_000, // no quick retry during the test
    });
    worker.start();
    await waitFor(() => worker.currentState === "failed", 5000, "failed state");
    expect(worker.currentIdentity()).toBeNull();
    expect(await worker.waitForIdentity(50)).toBeNull();
    worker.stop();
  });

  test("dial + TLS + HTTP latency together stay inside the probe budget (no stale per-stage budgets)", async () => {
    // Slow dial (400ms) + slow HTTP answer (400ms) with a 500ms total
    // budget. With per-stage remaining recomputed from the absolute
    // deadline, the HTTP read gets only what is LEFT (~95ms) and the whole
    // probe ends at ~500ms. With the old stale-budget code the HTTP stage
    // would get the full 500ms again and the probe would run ~905ms.
    const calls: DialCall[] = [];
    const slowDial = (host: string, port: number, dialTimeoutMs: number): Promise<net.Socket> => {
      calls.push({ host, port, dialTimeoutMs, at: Date.now() });
      return Bun.sleep(400).then(
        () =>
          new Promise<net.Socket>((resolve, reject) => {
            const sock = net.connect({ host: "127.0.0.1", port: serverPort });
            sock.once("connect", () => resolve(sock));
            sock.once("error", reject);
          }),
      );
    };
    const worker = new EgressIdentityWorker({
      dial: slowDial,
      endpoints: [{ host: "geo.test", path: "/slow" }],
      tlsCa: certPem,
      probeBudgetMs: 500,
      backoffBaseMs: 60_000,
    });
    workers.push(worker);
    const started = Date.now();
    worker.start();
    await waitFor(() => worker.currentState === "failed", 10_000, "failed state");
    const elapsed = Date.now() - started;
    worker.stop();
    // The dial really happened (lower bound) and the dial budget was
    // clamped to the remaining total budget, not the 1.5s default.
    expect(elapsed).toBeGreaterThanOrEqual(400);
    expect(calls[0]?.dialTimeoutMs).toBeLessThanOrEqual(500);
    // The combined stages respected the 500ms budget (+slack for timer
    // granularity); the stale-budget behavior would take ~905ms.
    expect(elapsed).toBeLessThan(750);
    expect(worker.currentIdentity()).toBeNull();
  });

  test("an unmapped country yields the timezone but no locale (never a guess)", async () => {
    geoAnswer = { ip: "203.0.113.7", timezone: "Antarctica/McMurdo", country_code: "AQ" };
    const calls: DialCall[] = [];
    const worker = makeWorker(calls);
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "initial resolution");
    expect(worker.currentIdentity()).toEqual({ timezone: "Antarctica/McMurdo" });
    worker.stop();
  });

  test("the raw public IP never appears in the worker logs", async () => {
    const calls: DialCall[] = [];
    const logs: string[] = [];
    const worker = makeWorker(
      calls,
      { endpoints: [{ host: "geo.test", path: "/ok-canary" }] },
      logs,
    );
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "initial resolution");
    worker.stop();
    expect(logs.length).toBeGreaterThan(0);
    for (const line of logs) {
      expect(line).not.toContain(CANARY_IP);
      expect(line).not.toContain("203.0.113");
    }
  });
});

// ---------------------------------------------------------------------------
// Refresh / backoff / skip semantics
// ---------------------------------------------------------------------------

describe("egress-identity refresh, backoff and skip semantics", () => {
  test("a failed refresh NEVER downgrades a ready cache — last-known keeps being served", async () => {
    const calls: DialCall[] = [];
    let failMode = false;
    const flakyDial = (host: string, port: number, dialTimeoutMs: number): Promise<net.Socket> => {
      calls.push({ host, port, dialTimeoutMs, at: Date.now() });
      if (failMode) return Promise.reject(new Error("simulated network down"));
      return makeFakeDial([])(host, port, dialTimeoutMs);
    };
    const worker = new EgressIdentityWorker({
      dial: flakyDial,
      endpoints: [{ host: "geo.test", path: "/ok" }],
      tlsCa: certPem,
      refreshBaseMs: 40,
      refreshJitterMs: 0,
      backoffBaseMs: 60_000,
      random: () => 0,
    });
    workers.push(worker);
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "initial resolution");
    const resolved = worker.currentIdentity();
    expect(resolved).toEqual({ locale: "pl-PL", timezone: "Europe/Warsaw" });
    // Every scheduled refresh now fails at the dial.
    failMode = true;
    const dialsAtFailure = calls.length;
    await waitFor(() => calls.length > dialsAtFailure, 5000, "refresh probe ran");
    await Bun.sleep(150);
    // The ready cache survives the failed refresh: state stays ready and the
    // last-known value keeps being served.
    expect(worker.currentState).toBe("ready");
    expect(worker.currentIdentity()).toEqual(resolved);
    worker.stop();
  });

  test("IP-unchanged skip: the probe still runs, but the identity re-map is skipped", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      refreshBaseMs: 40,
      refreshJitterMs: 0,
      backoffBaseMs: 60_000,
    });
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "initial resolution");
    expect(worker.currentIdentity()).toEqual({ locale: "pl-PL", timezone: "Europe/Warsaw" });
    const dialsAfterFirst = calls.length;
    // Same IP, different country: the refresh probe runs (dial count grows)
    // but the resolved identity is NOT re-mapped.
    geoAnswer = { ip: "203.0.113.7", timezone: "Europe/Berlin", country_code: "DE" };
    await waitFor(() => calls.length > dialsAfterFirst, 5000, "refresh probe ran");
    await Bun.sleep(80);
    expect(worker.currentIdentity()).toEqual({ locale: "pl-PL", timezone: "Europe/Warsaw" });
    // A genuinely changed IP re-maps the identity.
    geoAnswer = { ip: "198.51.100.23", timezone: "Europe/Berlin", country_code: "DE" };
    await waitFor(
      () => worker.currentIdentity()?.locale === "de-DE",
      5000,
      "identity re-map on IP change",
    );
    expect(worker.currentIdentity()).toEqual({ locale: "de-DE", timezone: "Europe/Berlin" });
    worker.stop();
  });

  test("IPv4-mapped IPv6 and the dotted quad count as the SAME egress IP", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      refreshBaseMs: 40,
      refreshJitterMs: 0,
      backoffBaseMs: 60_000,
    });
    geoAnswer = { ip: "::ffff:203.0.113.7", timezone: "Europe/Warsaw", country_code: "PL" };
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "initial resolution");
    expect(worker.currentIdentity()?.locale).toBe("pl-PL");
    const dialsAfterFirst = calls.length;
    // The same address as a plain dotted quad, different country: normalized
    // equal -> the identity re-map is skipped. The refresh probe itself MUST
    // still run (an egress change has to stay detectable).
    geoAnswer = { ip: "203.0.113.7", timezone: "Europe/Berlin", country_code: "DE" };
    await waitFor(() => calls.length > dialsAfterFirst, 5000, "refresh probe ran");
    expect(calls.length).toBeGreaterThan(dialsAfterFirst);
    await Bun.sleep(80);
    expect(worker.currentIdentity()).toEqual({ locale: "pl-PL", timezone: "Europe/Warsaw" });
    worker.stop();
  });

  test("backoff grows deterministically (base, doubling) and the cap bounds base + jitter", async () => {
    // Instant-failing dial: probe duration ~0, so the gap between attempt
    // starts IS the backoff delay. base=100, cap=250, random=0.5 (jitter 50):
    //   failure 1 -> min(100*2^0 + 50, 250) = 150
    //   failure 2 -> min(100*2^1 + 50, 250) = 250
    //   failure 3 -> min(100*2^2 + 50, 250) = 250 (cap bounds base + jitter)
    const calls: DialCall[] = [];
    const failingDial = (
      host: string,
      port: number,
      dialTimeoutMs: number,
    ): Promise<net.Socket> => {
      calls.push({ host, port, dialTimeoutMs, at: Date.now() });
      return Promise.reject(new Error("simulated dial failure"));
    };
    const worker = new EgressIdentityWorker({
      dial: failingDial,
      endpoints: [{ host: "geo.test", path: "/ok" }],
      backoffBaseMs: 100,
      backoffCapMs: 250,
      refreshBaseMs: 60_000,
      refreshJitterMs: 0,
      random: () => 0.5,
    });
    workers.push(worker);
    worker.start();
    await waitFor(() => calls.length >= 5, 10_000, "five backed-off probe attempts");
    worker.stop();
    const gaps = calls.slice(1).map((c, i) => c.at - (calls[i] as DialCall).at);
    const [g1, g2, g3] = gaps;
    // First retry after ~base + jitter (150ms) — NOT 2*base (the old
    // off-by-one scheduled 250ms here) and NOT zero.
    expect(g1).toBeGreaterThanOrEqual(100);
    expect(g1).toBeLessThan(230);
    // Doubling: the second gap is clearly larger than the first (~250ms).
    expect(g2).toBeGreaterThanOrEqual(200);
    expect(g2).toBeGreaterThan((g1 as number) + 40);
    // Cap: base + jitter together never exceed the cap (250ms) even though
    // the raw doubling would ask for 400+50.
    expect(g3).toBeLessThanOrEqual(350);
    expect(g3).toBeGreaterThanOrEqual(200);
  });
});

// ---------------------------------------------------------------------------
// Hybrid wait semantics (browser_open single-flight)
// ---------------------------------------------------------------------------

describe("egress-identity waitForIdentity (hybrid browser_open wait)", () => {
  test("concurrent waiters share ONE in-flight probe (single-flight)", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [{ host: "geo.test", path: "/slow" }],
    });
    worker.start();
    // Both waiters attach while the (400ms) probe is in flight.
    const [a, b] = await Promise.all([worker.waitForIdentity(5000), worker.waitForIdentity(5000)]);
    expect(a).toEqual({ locale: "pl-PL", timezone: "Europe/Warsaw" });
    expect(b).toEqual(a);
    // Exactly one probe was dialed — the waiters never spawn their own.
    expect(calls).toHaveLength(1);
    worker.stop();
  });

  test("a per-caller timeout answers null without cancelling the shared probe; the late result warms the cache", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [{ host: "geo.test", path: "/slow" }],
    });
    worker.start();
    // Caller-bound timeout far below the probe's 400ms answer time.
    const early = await worker.waitForIdentity(50);
    expect(early).toBeNull();
    expect(worker.currentIdentity()).toBeNull();
    // The probe itself was NOT cancelled: it completes late and warms the
    // cache, so the NEXT wait answers immediately with the resolved value.
    await waitFor(() => worker.currentIdentity() !== null, 5000, "late probe completion");
    expect(calls).toHaveLength(1);
    const late = await worker.waitForIdentity(50);
    expect(late).toEqual({ locale: "pl-PL", timezone: "Europe/Warsaw" });
    worker.stop();
  });

  test("an AbortSignal rejects the wait immediately without cancelling the probe", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [{ host: "geo.test", path: "/slow" }],
    });
    worker.start();
    const controller = new AbortController();
    const waiting = worker.waitForIdentity(5000, controller.signal);
    controller.abort();
    await expect(waiting).rejects.toThrow("cancelled");
    // The shared probe keeps running and still resolves the identity.
    await waitFor(() => worker.currentIdentity() !== null, 5000, "probe survives caller abort");
    expect(calls).toHaveLength(1);
    worker.stop();
  });

  test("no in-flight probe and no ready value answers null immediately (failed/backoff)", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [{ host: "geo.test", path: "/hold" }],
      probeBudgetMs: 50,
      backoffBaseMs: 60_000,
    });
    worker.start();
    await waitFor(() => worker.currentState === "failed", 5000, "failed state");
    const started = Date.now();
    expect(await worker.waitForIdentity(5000)).toBeNull();
    expect(Date.now() - started).toBeLessThan(500);
    worker.stop();
  });

  test("a ready cache answers immediately even while a refresh is held in flight", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [{ host: "geo.test", path: "/ok" }],
      refreshBaseMs: 40,
      refreshJitterMs: 0,
      probeBudgetMs: 60_000, // the parked refresh would hang without stop
    });
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "initial resolution");
    // Park the NEXT (scheduled) refresh in flight: the server holds the
    // request open, so the probe hangs in the HTTP-read stage.
    holdOkRequests = true;
    const dialsBefore = calls.length;
    await waitFor(() => calls.length > dialsBefore, 5000, "refresh probe in flight");
    // While that refresh hangs, the ready cache still answers a wait
    // immediately — the open path never blocks on the background refresh.
    const started = Date.now();
    const value = await worker.waitForIdentity(60_000);
    expect(Date.now() - started).toBeLessThan(1000);
    expect(value).toEqual({ locale: "pl-PL", timezone: "Europe/Warsaw" });
    expect(worker.currentState).toBe("ready");
    worker.stop();
  });
});

// ---------------------------------------------------------------------------
// Lifecycle / teardown
// ---------------------------------------------------------------------------

describe("egress-identity lifecycle", () => {
  test("stop() aborts the in-flight probe and no new probe starts afterwards", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [{ host: "geo.test", path: "/hold" }],
      refreshBaseMs: 40,
      refreshJitterMs: 0,
      probeBudgetMs: 60_000, // the in-flight probe would hang without stop
    });
    worker.start();
    await waitFor(() => calls.length >= 1, 5000, "probe started");
    worker.stop("test");
    const dialsAtStop = calls.length;
    // No new probe after stop, even past several refresh intervals.
    await Bun.sleep(200);
    expect(calls.length).toBe(dialsAtStop);
    expect(worker.isStopped).toBe(true);
    expect(worker.currentIdentity()).toBeNull();
    expect(await worker.waitForIdentity(50)).toBeNull();
  });

  test("stop() settles a waiter on the in-flight HTTP read immediately (not at the stage timer)", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [{ host: "geo.test", path: "/hold" }],
      probeBudgetMs: 60_000, // without the close/error settle, this would hang 60s
    });
    worker.start();
    await waitFor(() => calls.length >= 1, 5000, "probe started");
    // A waiter attached to the in-flight probe with a huge timeout.
    const waiting = worker.waitForIdentity(60_000);
    const started = Date.now();
    worker.stop("test");
    // stop() destroys the socket with an explicit error; the HTTP stage
    // settles on the close/error events, the probe unwinds and the waiter
    // resolves null — all far below the 60s stage timer.
    const value = await Promise.race([waiting, Bun.sleep(5000).then(() => "timed-out" as const)]);
    expect(value).toBeNull();
    expect(Date.now() - started).toBeLessThan(5000);
  });

  test("stop() settles a waiter parked in the TLS handshake stage immediately", async () => {
    const calls: DialCall[] = [];
    // Fake dial to the plain TCP hang server: the TLS handshake never
    // completes, parking the worker inside connectTls.
    const hangDial = (host: string, port: number, dialTimeoutMs: number): Promise<net.Socket> => {
      calls.push({ host, port, dialTimeoutMs, at: Date.now() });
      return new Promise((resolve, reject) => {
        const sock = net.connect({ host: "127.0.0.1", port: hangServerPort });
        sock.once("connect", () => resolve(sock));
        sock.once("error", reject);
      });
    };
    const worker = new EgressIdentityWorker({
      dial: hangDial,
      endpoints: [{ host: "geo.test", path: "/ok" }],
      tlsCa: certPem,
      probeBudgetMs: 60_000,
    });
    workers.push(worker);
    worker.start();
    await waitFor(() => calls.length >= 1, 5000, "probe started");
    const waiting = worker.waitForIdentity(60_000);
    const started = Date.now();
    worker.stop("test");
    const value = await Promise.race([waiting, Bun.sleep(5000).then(() => "timed-out" as const)]);
    expect(value).toBeNull();
    expect(Date.now() - started).toBeLessThan(5000);
  });

  test("stop() before start() means no probe ever runs", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls);
    worker.stop("early");
    worker.start();
    await Bun.sleep(100);
    expect(calls).toHaveLength(0);
  });

  test("start() is idempotent — a second start never doubles the probe", async () => {
    const calls: DialCall[] = [];
    const worker = makeWorker(calls, {
      endpoints: [{ host: "geo.test", path: "/slow" }],
    });
    worker.start();
    worker.start();
    await waitFor(() => worker.currentIdentity() !== null, 5000, "initial resolution");
    expect(calls).toHaveLength(1);
    worker.stop();
  });
});
