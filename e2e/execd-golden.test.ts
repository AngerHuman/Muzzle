import { afterEach, describe, expect, test } from "bun:test";
import { createHash, createPrivateKey, createPublicKey, sign as cryptoSign } from "node:crypto";
import { mkdtempSync, readFileSync, realpathSync, rmSync, statSync } from "node:fs";
import { connect, createServer, type Server, type Socket } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExecdErrorCode } from "@muzzle/protocol/execd";
import type { HostState } from "@muzzle/protocol/host-state";
import {
  SUDO_GRANT_DOMAIN_PREFIX,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import { createExecdClient, type ExecdClient, ExecdError } from "../clients/basic/src/execd/client";
import { type AuditEntry, createAuditSink } from "../clients/execd/src/audit";
import {
  EXECD_DEFAULTS,
  type ExecdRuntimeConfig,
  type GrantKeySet,
} from "../clients/execd/src/config";
import { createHostSnapshot } from "../clients/execd/src/host-snapshot";
import { FIXED_PATH } from "../clients/execd/src/invariants";
import { JtiStore } from "../clients/execd/src/jti-store";
import { Executor } from "../clients/execd/src/runner";
import { type ExecdServer, startExecdServer } from "../clients/execd/src/server";

/**
 * F38/RC8 golden frames on the REAL boundary: the production `createExecdClient`
 * (clients/basic) talking over a temporary UDS to the production
 * `startExecdServer` (clients/execd) backed by the production `Executor`/runner,
 * with real SO_PEERCRED identity, a real JtiStore and a real audit sink.
 *
 * A test-only recording UDS proxy sits between client and server and forwards
 * bytes unchanged while capturing both directions, so every assertion below
 * compares RAW wire bytes against independent literal NDJSON vectors — the
 * expected frames are written out by hand here, never produced with
 * `encodeExecdOk`/`encodeExecdError` or any other producer-side helper.
 *
 * Only genuinely dynamic VALUES are normalized before comparison (version
 * string, durationMs, sha256 hashes, execPath, the grant's base64url envelope):
 * field names, key order, compactness and the trailing newline are always
 * asserted exactly, so a producer/consumer drift (a renamed field, a dropped
 * guard key, a fake that no longer matches the real daemon) fails this suite.
 *
 * The suite needs Linux (SO_PEERCRED) and skips itself elsewhere; exec cases
 * additionally need a root-owned, non-writable payload binary on the fixed
 * PATH (the same discovery `clients/execd/src/runner.test.ts` uses) and a
 * non-root caller uid (the grant DTO requires callerUid >= 1).
 */

const linux = process.platform === "linux";
const testOnLinux = linux ? test : test.skip;
const CALLER_UID = process.getuid?.() ?? -1;
const CALLER_GID = process.getgid?.() ?? -1;
/** The grant payload DTO requires callerUid >= 1; root runs skip the exec cases. */
const testWithCaller = linux && CALLER_UID >= 1 ? test : test.skip;

const HOST_ID = "host_golden_0001";
const EXCLAVE_ID = "ex_golden";

/**
 * Test-only fixture key (generated once, pinned here so the golden vectors can
 * carry the kid as a literal). The setup asserts the derived kid still matches
 * the pinned literal, so editing the PEM fails loudly instead of silently
 * shifting every vector.
 */
const TEST_PRIVATE_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIAZ7Tt6CoFS/mDY3mo4MC/eJhfrFXqvirEnD2BcMCI5q
-----END PRIVATE KEY-----
`;
const TEST_KID = "0e99138307f15fb7";

interface Target {
  command: string;
  execPath: string;
}

/** The first candidate that resolves through the fixed PATH to a root-owned, non-writable file. */
function findTarget(candidates: string[]): Target | null {
  for (const command of candidates) {
    const resolved = Bun.which(command, { PATH: FIXED_PATH });
    if (resolved === null) continue;
    try {
      const execPath = realpathSync(resolved);
      const stats = statSync(execPath);
      if (stats.uid === 0 && (stats.mode & 0o022) === 0) return { command, execPath };
    } catch {
      // Unreadable candidate: try the next one.
    }
  }
  return null;
}

const echoTarget = findTarget(["echo"]);
const testWithBinary = echoTarget === null ? test.skip : testOnLinux;
const testWithBinaryAndCaller = echoTarget === null ? test.skip : testWithCaller;

function sha256Of(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

// --- the recording proxy -----------------------------------------------------------------

interface RecordedConnection {
  request: Buffer[];
  response: Buffer[];
}

/**
 * Test-only UDS proxy: accepts on `listenSocketPath`, opens one upstream
 * connection to `targetSocketPath` per accepted socket and forwards bytes
 * unchanged in both directions while recording them. Nothing is parsed,
 * reframed or altered — the recordings are the raw wire bytes.
 */
class RecordingUdsProxy {
  private readonly connections: RecordedConnection[] = [];
  private readonly sockets = new Set<Socket>();

  private constructor(
    private readonly server: Server,
    readonly socketPath: string,
  ) {}

  static async start(
    targetSocketPath: string,
    listenSocketPath: string,
  ): Promise<RecordingUdsProxy> {
    let proxy: RecordingUdsProxy;
    const server = createServer((clientSocket) => {
      const upstream = connect(targetSocketPath);
      const recorded: RecordedConnection = { request: [], response: [] };
      proxy.connections.push(recorded);
      proxy.sockets.add(clientSocket);
      proxy.sockets.add(upstream);
      clientSocket.on("data", (chunk: Buffer) => {
        recorded.request.push(chunk);
        upstream.write(chunk);
      });
      upstream.on("data", (chunk: Buffer) => {
        recorded.response.push(chunk);
        clientSocket.write(chunk);
      });
      clientSocket.on("close", () => upstream.destroy());
      upstream.on("close", () => clientSocket.destroy());
      clientSocket.on("error", () => upstream.destroy());
      upstream.on("error", () => clientSocket.destroy());
    });
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(listenSocketPath, () => {
        server.removeListener("error", reject);
        resolve();
      });
    });
    proxy = new RecordingUdsProxy(server, listenSocketPath);
    return proxy;
  }

  /**
   * The raw request/response lines of connection `index` (accept order), once
   * both directions have seen a complete newline-terminated frame.
   */
  async frame(index: number): Promise<{ request: string; response: string }> {
    const deadline = Date.now() + 5_000;
    for (;;) {
      const recorded = this.connections[index];
      if (recorded !== undefined) {
        const request = Buffer.concat(recorded.request).toString("utf8");
        const response = Buffer.concat(recorded.response).toString("utf8");
        if (request.includes("\n") && response.includes("\n")) return { request, response };
      }
      if (Date.now() >= deadline) {
        throw new Error(`timed out waiting for recorded frame ${index}`);
      }
      await Bun.sleep(10);
    }
  }

  async close(): Promise<void> {
    for (const socket of this.sockets) socket.destroy();
    this.sockets.clear();
    await new Promise<void>((resolve) => this.server.close(() => resolve()));
  }
}

/**
 * Replaces only the genuinely dynamic VALUES with placeholders; field names,
 * key order, structure and framing stay fully visible in the comparison.
 */
function normalizeDynamic(raw: string): string {
  return raw
    .replace(/"version":"[^"]*"/g, '"version":"<VERSION>"')
    .replace(/"durationMs":\d+/g, '"durationMs":<DURATION_MS>')
    .replace(/"execPath":"[^"]*"/g, '"execPath":"<EXEC_PATH>"')
    .replace(/"(?:binarySha256|outputSha256)":"[0-9a-f]{64}"/g, (match) =>
      match.replace(/[0-9a-f]{64}/, "<SHA256>"),
    )
    .replace(/"payloadB64":"[^"]*"/g, '"payloadB64":"<PAYLOAD_B64>"')
    .replace(/"sigB64":"[^"]*"/g, '"sigB64":"<SIG_B64>"');
}

// --- harness --------------------------------------------------------------------------------

const dirs: string[] = [];
const servers: ExecdServer[] = [];
const proxies: RecordingUdsProxy[] = [];
const executors: Executor[] = [];
const stores: JtiStore[] = [];
const sockets: Socket[] = [];

afterEach(async () => {
  for (const socket of sockets.splice(0)) socket.destroy();
  for (const proxy of proxies.splice(0)) await proxy.close();
  for (const server of servers.splice(0)) await server.close();
  for (const executor of executors.splice(0)) await executor.shutdown();
  for (const store of stores.splice(0)) store.close();
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** The pinned fixture key set; throws when the PEM no longer derives TEST_KID. */
function testKeySet(): GrantKeySet {
  const privateKey = createPrivateKey(TEST_PRIVATE_KEY_PEM);
  const publicKey = createPublicKey(privateKey);
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const spkiSha256 = createHash("sha256").update(spkiDer).digest("hex");
  const kid = spkiSha256.slice(0, 16);
  if (kid !== TEST_KID) {
    throw new Error(`golden fixture key drifted: derived kid ${kid}, pinned ${TEST_KID}`);
  }
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  return { keys: [{ kid, alg: "ed25519", pubPem, spkiSha256, key: publicKey }] };
}

interface Harness {
  client: ExecdClient;
  proxy: RecordingUdsProxy;
  serverSocketPath: string;
  auditLines: string[];
  entries(): AuditEntry[];
}

/**
 * Real client -> recording proxy -> real server -> real Executor, all in this
 * process over temporary UDS paths. `skipSocketOwnership` is the documented
 * non-root test seam; every other component is the production code path.
 */
async function startHarness(configOverrides: Partial<ExecdRuntimeConfig> = {}): Promise<Harness> {
  const dir = mkdtempSync(join(tmpdir(), "muzzle-execd-golden-"));
  dirs.push(dir);
  const config: ExecdRuntimeConfig = {
    ...EXECD_DEFAULTS,
    maxConcurrentExecs: 4,
    maxConcurrentPerUid: 4,
    maxTimeoutMs: 10_000,
    maxOutputBytes: 65_536,
    // The fixture claims run as the test uid; the root-scope refusal is
    // exercised by the root e2e suite, not here.
    requireSystemdScopeForRoot: false,
    useSystemdScope: false,
    ...configOverrides,
  };
  const host: HostState = {
    v: 1,
    hostId: HOST_ID,
    allowedUids: [CALLER_UID],
    allowedExclaves: [EXCLAVE_ID],
  };
  const snapshot = createHostSnapshot(config, host, testKeySet());
  const auditLines: string[] = [];
  const audit = createAuditSink((line) => auditLines.push(line));
  const jti = JtiStore.open(join(dir, "jti.db"));
  stores.push(jti);
  const executor = new Executor({ snapshot: () => snapshot, jti, audit });
  executors.push(executor);
  const serverSocketPath = join(dir, "server.sock");
  const server = await startExecdServer(
    { snapshot: () => snapshot, executor, audit, socketPath: serverSocketPath },
    { skipSocketOwnership: true },
  );
  servers.push(server);
  const proxySocketPath = join(dir, "proxy.sock");
  const proxy = await RecordingUdsProxy.start(serverSocketPath, proxySocketPath);
  proxies.push(proxy);
  const client = createExecdClient({ socketPath: proxySocketPath, timeoutMs: 5_000 });
  return {
    client,
    proxy,
    serverSocketPath,
    auditLines,
    entries: () => auditLines.map((line) => JSON.parse(line) as AuditEntry),
  };
}

/** Opens a raw socket through the proxy (recorded like any client connection). */
async function openRaw(proxy: RecordingUdsProxy): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = connect(proxy.socketPath);
    sockets.push(socket);
    socket.once("connect", () => resolve(socket));
    socket.once("error", reject);
  });
}

// --- independent signing oracle --------------------------------------------------------------

/** Signs a claim exactly like the Hub (`server/src/features/sudo/signing.ts`): domainPrefix || payloadB64. */
function signGrant(claim: SudoGrantPayload): SudoGrantEnvelope {
  const privateKey = createPrivateKey(TEST_PRIVATE_KEY_PEM);
  const payloadB64 = Buffer.from(JSON.stringify(claim), "utf8").toString("base64url");
  const signature = cryptoSign(
    null,
    Buffer.concat([
      Buffer.from(SUDO_GRANT_DOMAIN_PREFIX, "utf8"),
      Buffer.from(payloadB64, "ascii"),
    ]),
    privateKey,
  );
  return { payloadB64, sigB64: signature.toString("base64url") };
}

function goldenClaim(overrides: Partial<SudoGrantPayload> = {}): SudoGrantPayload {
  const nowSec = Math.floor(Date.now() / 1000);
  if (echoTarget === null) throw new Error("golden exec cases need a root-owned echo binary");
  return {
    v: 1,
    kid: TEST_KID,
    alg: "ed25519",
    jti: "jti-golden-0001",
    requestId: "sr_golden_0001",
    exclaveId: EXCLAVE_ID,
    hostId: HOST_ID,
    callerUid: CALLER_UID,
    execPath: echoTarget.execPath,
    binarySha256: sha256Of(echoTarget.execPath),
    argv: ["golden"],
    cwd: "/",
    runAsUid: CALLER_UID,
    runAsGid: CALLER_GID,
    timeoutMs: 5_000,
    maxOutputBytes: 65_536,
    iat: nowSec - 1,
    exp: nowSec + 30,
    ...overrides,
  };
}

async function expectExecdError(
  promise: Promise<unknown>,
  code: ExecdErrorCode,
): Promise<ExecdError> {
  try {
    await promise;
  } catch (error) {
    if (!(error instanceof ExecdError)) throw error;
    expect(error.code).toBe(code);
    return error;
  }
  throw new Error(`expected an ExecdError with code ${code}`);
}

// --- the golden vectors ----------------------------------------------------------------------

describe("execd golden frames (real client <-> real daemon)", () => {
  testOnLinux("probe: exact request and response bytes over the recording proxy", async () => {
    const harness = await startHarness();
    const probe = await harness.client.probe();

    expect(probe).toMatchObject({
      available: true,
      hostId: HOST_ID,
      pinnedGrantKids: [TEST_KID],
      callerUid: CALLER_UID,
    });

    const { request, response } = await harness.proxy.frame(0);
    // Literal vector, written by hand against the Phase 2 contract — not
    // produced by any encode helper.
    expect(request).toBe('{"id":1,"op":"probe","params":{}}\n');
    expect(normalizeDynamic(response)).toBe(
      `{"id":1,"ok":true,"result":{"available":true,"version":"<VERSION>",` +
        `"os":"${process.platform}","arch":"${process.arch}","hostId":"${HOST_ID}",` +
        `"pinnedGrantKids":["${TEST_KID}"],"callerUid":${CALLER_UID}}}\n`,
    );
    // v2 dropped both policy projections: the exact key set above proves
    // there is no policyHash/profiles field riding along.
  });

  testWithBinary("prepare: exact params frames and plan result bytes", async () => {
    const harness = await startHarness();
    const prepared = await harness.client.prepare({
      command: "echo",
      args: ["golden"],
      cwd: "/",
    });
    expect(prepared).toMatchObject({
      hostId: HOST_ID,
      callerUid: CALLER_UID,
      command: "echo",
      argv: ["golden"],
      cwd: "/",
      maxTimeoutMs: 10_000,
      maxOutputBytes: 65_536,
    });

    // Undefined fields stay out of the frame; ids keep growing on one client.
    await harness.client.prepare({ command: "echo" });

    const first = await harness.proxy.frame(0);
    expect(first.request).toBe(
      '{"id":1,"op":"prepare","params":{"command":"echo","args":["golden"],"cwd":"/"}}\n',
    );
    expect(normalizeDynamic(first.response)).toBe(
      `{"id":1,"ok":true,"result":{"hostId":"${HOST_ID}","callerUid":${CALLER_UID},` +
        `"command":"echo","execPath":"<EXEC_PATH>","binarySha256":"<SHA256>",` +
        `"argv":["golden"],"cwd":"/","maxTimeoutMs":10000,"maxOutputBytes":65536}}\n`,
    );

    const second = await harness.proxy.frame(1);
    expect(second.request).toBe('{"id":2,"op":"prepare","params":{"command":"echo"}}\n');
    expect(normalizeDynamic(second.response)).toBe(
      `{"id":2,"ok":true,"result":{"hostId":"${HOST_ID}","callerUid":${CALLER_UID},` +
        `"command":"echo","execPath":"<EXEC_PATH>","binarySha256":"<SHA256>",` +
        `"argv":[],"cwd":"/","maxTimeoutMs":10000,"maxOutputBytes":65536}}\n`,
    );
  });

  testOnLinux(
    "prepare of an unknown command answers the literal binary_not_found frame",
    async () => {
      const harness = await startHarness();
      const error = await expectExecdError(
        harness.client.prepare({ command: "definitely-not-on-path-golden" }),
        "binary_not_found",
      );
      expect(error.retryable).toBe(false);
      expect(error.message).toBe(
        "muzzle: execd: binary_not_found: `definitely-not-on-path-golden` is not on the fixed PATH.",
      );
      expect(error.details).toEqual({ command: "definitely-not-on-path-golden" });

      const { request, response } = await harness.proxy.frame(0);
      expect(request).toBe(
        '{"id":1,"op":"prepare","params":{"command":"definitely-not-on-path-golden"}}\n',
      );
      expect(response).toBe(
        '{"id":1,"ok":false,"code":"binary_not_found",' +
          '"message":"`definitely-not-on-path-golden` is not on the fixed PATH.",' +
          '"retryable":false,"details":{"command":"definitely-not-on-path-golden"}}\n',
      );
    },
  );

  testWithBinaryAndCaller("exec: exact grant frame, result bytes and the audit trail", async () => {
    const harness = await startHarness();
    const claim = goldenClaim();
    const grant = signGrant(claim);
    const result = await harness.client.exec(grant, 5_000);

    expect(result).toMatchObject({
      jti: "jti-golden-0001",
      requestId: "sr_golden_0001",
      exitCode: 0,
      signal: null,
      stdout: "golden\n",
      stderr: "",
      stdoutBytes: 7,
      stderrBytes: 0,
      stdoutTruncated: false,
      stderrTruncated: false,
    });
    expect(result.durationMs).toBeGreaterThanOrEqual(0);
    expect(result.outputSha256).toMatch(/^[0-9a-f]{64}$/);

    const { request, response } = await harness.proxy.frame(0);
    expect(normalizeDynamic(request)).toBe(
      '{"id":1,"op":"exec","params":{"grant":{"payloadB64":"<PAYLOAD_B64>",' +
        '"sigB64":"<SIG_B64>"}}}\n',
    );
    // The envelope on the wire decodes back to the exact signed claim.
    const sentGrant = (JSON.parse(request) as { params: { grant: SudoGrantEnvelope } }).params
      .grant;
    expect(JSON.parse(Buffer.from(sentGrant.payloadB64, "base64url").toString("utf8"))).toEqual(
      claim,
    );
    expect(normalizeDynamic(response)).toBe(
      '{"id":1,"ok":true,"result":{"jti":"jti-golden-0001","requestId":"sr_golden_0001",' +
        '"exitCode":0,"signal":null,"durationMs":<DURATION_MS>,"stdout":"golden\\n",' +
        '"stderr":"","stdoutBytes":7,"stderrBytes":0,"stdoutTruncated":false,' +
        '"stderrTruncated":false,"outputSha256":"<SHA256>"}}\n',
    );

    // The peer identity the server derived from SO_PEERCRED rides into the
    // audit trail (the routing assertion the stub-executor suite used to make).
    const execEntry = harness.entries().find((entry) => entry.event === "exec");
    expect(execEntry).toMatchObject({
      event: "exec",
      status: "ok",
      hostId: HOST_ID,
      exclaveId: EXCLAVE_ID,
      requestId: "sr_golden_0001",
      jti: "jti-golden-0001",
      callerUid: CALLER_UID,
      callerPid: process.pid,
      exitCode: 0,
      argvCount: 1,
    });
  });

  testWithBinaryAndCaller("a replayed grant answers the literal grant_replayed frame", async () => {
    const harness = await startHarness();
    const grant = signGrant(goldenClaim());
    await harness.client.exec(grant, 5_000);

    const error = await expectExecdError(harness.client.exec(grant, 5_000), "grant_replayed");
    expect(error.retryable).toBe(false);
    expect(error.message).toBe("muzzle: execd: grant_replayed: Grant jti was already spent.");
    expect(error.details).toEqual({ jti: "jti-golden-0001" });

    const { response } = await harness.proxy.frame(1);
    expect(response).toBe(
      '{"id":2,"ok":false,"code":"grant_replayed","message":"Grant jti was already spent.",' +
        '"retryable":false,"details":{"jti":"jti-golden-0001"}}\n',
    );
  });

  testOnLinux("cancel answers the literal frame through the real attempt registry", async () => {
    const harness = await startHarness();
    // Nothing is in flight, so the real registry reports cancelled: false.
    expect(await harness.client.cancel("jti-golden-0001")).toBe(false);
    expect(await harness.client.cancel("jti-golden-0002", "mcp_cancelled")).toBe(false);

    const first = await harness.proxy.frame(0);
    expect(first.request).toBe('{"id":1,"op":"cancel","params":{"jti":"jti-golden-0001"}}\n');
    expect(first.response).toBe('{"id":1,"ok":true,"result":{"cancelled":false}}\n');

    const second = await harness.proxy.frame(1);
    expect(second.request).toBe(
      '{"id":2,"op":"cancel","params":{"jti":"jti-golden-0002","reason":"mcp_cancelled"}}\n',
    );
    expect(second.response).toBe('{"id":2,"ok":true,"result":{"cancelled":false}}\n');
  });

  testOnLinux(
    "raw socket: unknown op and malformed JSON answer literal bad_request frames",
    async () => {
      const harness = await startHarness();

      const unknownOp = await openRaw(harness.proxy);
      unknownOp.write('{"id":7,"op":"dance","params":{}}\n');
      const unknownFrame = await harness.proxy.frame(0);
      expect(unknownFrame.request).toBe('{"id":7,"op":"dance","params":{}}\n');
      expect(unknownFrame.response).toBe(
        '{"id":7,"ok":false,"code":"bad_request","message":"Unknown operation.",' +
          '"retryable":false}\n',
      );
      unknownOp.destroy();

      const malformed = await openRaw(harness.proxy);
      malformed.write("this is not json\n");
      const malformedFrame = await harness.proxy.frame(1);
      expect(malformedFrame.request).toBe("this is not json\n");
      // The id was not readable, so the frame echoes id 0.
      expect(malformedFrame.response).toBe(
        '{"id":0,"ok":false,"code":"bad_request","message":"Invalid JSON.","retryable":false}\n',
      );
      malformed.destroy();
    },
  );

  testWithBinary("an over-cap peer answers the literal retryable executor_busy frame", async () => {
    const harness = await startHarness({ maxConnections: 1 });
    // One admitted connection held open saturates the admission cap; the
    // next connection is answered per frame instead of being dropped.
    const held = await new Promise<Socket>((resolve, reject) => {
      const socket = connect(harness.serverSocketPath);
      sockets.push(socket);
      socket.once("connect", () => resolve(socket));
      socket.once("error", reject);
    });

    const error = await expectExecdError(
      harness.client.prepare({ command: "echo" }),
      "executor_busy",
    );
    expect(error.retryable).toBe(true);
    expect(error.message).toBe("muzzle: execd: executor_busy: All 1 connection slots are busy.");

    const { response } = await harness.proxy.frame(0);
    expect(response).toBe(
      '{"id":1,"ok":false,"code":"executor_busy","message":"All 1 connection slots are busy.",' +
        '"retryable":true}\n',
    );
    held.destroy();
  });
});
