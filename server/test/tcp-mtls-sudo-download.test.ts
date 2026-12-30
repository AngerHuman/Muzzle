import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { MESSAGE_TYPE } from "@muzzle/wire";
import type { MockExclaveCredentials, TestContext } from "./helpers";
import {
  closeTrackedConnections,
  connectExclaveTcp,
  isMessage,
  makeTestServer,
  openExclave,
  trackConnection,
} from "./helpers";

/**
 * Wire-level proof of the installer's secret-free download: a real exclave
 * mTLS connection whose FIRST frame is the `sudo.execdDownloadToken` op (no
 * HELLO, no session slot), answered by the real hub + sudo ops + execd
 * distribution, then the token-free `/api/execd/download` fetched with the
 * minted Bearer token. The GitHub release API is stubbed by a local HTTP
 * server (`execdGithubApiBase` override), so no external network is involved.
 *
 * T24a: the stubbed release carries NO `.sig` assets, so this suite runs the
 * Hub with the explicit temporary unsigned opt-in
 * (`execdAllowUnsignedReleases`, mirroring MUZZLE_EXECD_ALLOW_UNSIGNED_RELEASES)
 * and pins the honest labelling (no `signatureB64` in the mint, no
 * `x-execd-signature` header). The signed path itself — valid/tampered/
 * missing/wrong-key signatures — is pinned in
 * server/src/features/sudo/execd-dist.test.ts and routes.test.ts, which
 * inject their own test keypair through the verify seam (the production
 * pinned key cannot sign a stub release).
 */

const FAKE_VERSION = "2.0.0";
const FAKE_BINARY = new TextEncoder().encode("fake muzzle-execd binary for the mTLS mint test\n");
const FAKE_SHA256 = new Bun.CryptoHasher("sha256").update(FAKE_BINARY).digest("hex");
const BINARY_NAME = `muzzle-execd-${FAKE_VERSION}-linux-x64`;

let stub: ReturnType<typeof Bun.serve>;
let ctx: TestContext;

beforeAll(async () => {
  stub = Bun.serve({
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      const origin = `http://127.0.0.1:${stub.port}`;
      if (url.pathname.endsWith("/releases")) {
        return Response.json([
          {
            tag_name: `execd-v${FAKE_VERSION}`,
            prerelease: false,
            assets: [
              { name: BINARY_NAME, browser_download_url: `${origin}/assets/${BINARY_NAME}` },
              {
                name: "sha256sums.txt",
                browser_download_url: `${origin}/assets/sha256sums.txt`,
              },
            ],
          },
        ]);
      }
      if (url.pathname === "/assets/sha256sums.txt") {
        return new Response(`${FAKE_SHA256}  ${BINARY_NAME}\n`);
      }
      if (url.pathname === `/assets/${BINARY_NAME}`) {
        return new Response(FAKE_BINARY);
      }
      return new Response("not found", { status: 404 });
    },
  });
  ctx = await makeTestServer({
    execdGithubApiBase: `http://127.0.0.1:${stub.port}`,
    execdGithubRepo: "acme/muzzle",
    // T24a: the stub release is unsigned; accept it only through the explicit
    // temporary opt-in (default OFF would fail closed here).
    execdAllowUnsignedReleases: true,
  });
});

afterAll(async () => {
  await ctx.cleanup();
  stub.stop(true);
});

beforeEach(async () => {
  await ctx.login();
});

afterEach(async () => {
  await closeTrackedConnections();
});

interface OpAnswer {
  kind: "result" | "error";
  result?: Record<string, unknown>;
  code?: string;
  details?: Record<string, unknown>;
}

/**
 * Sends one op as the very first frame of a fresh mTLS connection (the
 * ephemeral pre-HELLO path) and resolves with the single answer frame plus
 * the terminal close.
 */
async function sendEphemeralOp(
  credentials: MockExclaveCredentials,
  method: string,
  params: Record<string, unknown>,
  opId = 1,
): Promise<{ answer: OpAnswer; closed: { code: number; reason: string } }> {
  const connection = trackConnection(await connectExclaveTcp(ctx, credentials));
  connection.send({ type: MESSAGE_TYPE.OP, opId, method, params, deadlineMs: 30_000 });
  const message = (await connection.waitFor(
    (m) =>
      (isMessage(m, MESSAGE_TYPE.RESULT) || isMessage(m, MESSAGE_TYPE.ERROR)) &&
      (m as { opId?: unknown }).opId === opId,
    10_000,
  )) as Record<string, unknown>;
  const closed = await connection.closed;
  if (isMessage(message, MESSAGE_TYPE.RESULT)) {
    return {
      answer: { kind: "result", result: message.result as Record<string, unknown> },
      closed,
    };
  }
  return {
    answer: {
      kind: "error",
      code: message.code as string,
      details: message.details as Record<string, unknown> | undefined,
    },
    closed,
  };
}

/** Flips the sudo gate on through the admin API (the bootstrap flow). */
async function enableSudo(exclaveId: string): Promise<void> {
  const response = await ctx.api(`/api/exclaves/${exclaveId}/sudo`, {
    method: "PATCH",
    body: JSON.stringify({ enabled: true }),
  });
  expect(response.status).toBe(200);
}

describe("ephemeral sudo.execdDownloadToken over exclave mTLS", () => {
  test("mints pre-HELLO, then the Bearer download succeeds exactly once", async () => {
    const built = await ctx.buildMockExclave();
    // Bootstrap: the gate opens before any execd/posture exists.
    await enableSudo(built.exclave.id);

    const { answer, closed } = await sendEphemeralOp(
      built.credentials,
      "sudo.execdDownloadToken",
      {},
    );
    expect(answer.kind).toBe("result");
    const mint = answer.result as {
      token: string;
      target: string;
      version: string;
      sha256: string;
      signatureB64?: string;
      url: string;
      expiresAt: string;
    };
    expect(mint.token).toStartWith("exd_");
    expect(mint.target).toBe("bun-linux-x64");
    expect(mint.version).toBe(FAKE_VERSION);
    expect(mint.sha256).toBe(FAKE_SHA256);
    // T24a: the unsigned opt-in labels the mint honestly — no signature.
    expect(mint.signatureB64).toBeUndefined();
    // The URL never carries the token.
    expect(mint.url).toBe("/api/execd/download");
    expect(mint.url).not.toContain(mint.token);
    expect(Number.isNaN(Date.parse(mint.expiresAt))).toBe(false);
    // One answer, then a clean close.
    expect(closed.code).toBe(1000);

    // The ephemeral op ran outside the session slot: no session row, and the
    // ops_log entry carries a null sessionId.
    const sessionCount = ctx.instance.db
      .query("SELECT COUNT(*) AS n FROM sessions WHERE exclave_id = ?")
      .get(built.exclave.id) as { n: number };
    expect(sessionCount.n).toBe(0);
    const logRow = ctx.instance.db
      .query(
        "SELECT session_id, status FROM ops_log WHERE exclave_id = ? AND method = 'sudo.execdDownloadToken'",
      )
      .get(built.exclave.id) as { session_id: string | null; status: string };
    expect(logRow.session_id).toBeNull();
    expect(logRow.status).toBe("ok");

    // The grant keys validate the token without consuming it.
    const keys = await fetch(`${ctx.baseUrl}/api/sudo/signing-keys`, {
      headers: { authorization: `Bearer ${mint.token}` },
    });
    expect(keys.status).toBe(200);

    // The download consumes the token and serves the verified artifact.
    const download = await fetch(`${ctx.baseUrl}${mint.url}`, {
      headers: { authorization: `Bearer ${mint.token}` },
    });
    expect(download.status).toBe(200);
    expect(download.headers.get("x-execd-sha256")).toBe(FAKE_SHA256);
    // T24a: no signature header for an unsigned (opt-in) release.
    expect(download.headers.get("x-execd-signature")).toBeNull();
    expect(new Uint8Array(await download.arrayBuffer())).toEqual(FAKE_BINARY);

    // Single-use: the replay is dead.
    const replay = await fetch(`${ctx.baseUrl}${mint.url}`, {
      headers: { authorization: `Bearer ${mint.token}` },
    });
    expect(replay.status).toBe(401);

    // A query-string token is never honored.
    const queryToken = await fetch(`${ctx.baseUrl}${mint.url}?token=${mint.token}`);
    expect(queryToken.status).toBe(401);
  });

  test("refuses the mint while the sudo gate is disabled", async () => {
    const built = await ctx.buildMockExclave();
    const { answer, closed } = await sendEphemeralOp(
      built.credentials,
      "sudo.execdDownloadToken",
      {},
    );
    expect(answer.kind).toBe("error");
    expect(answer.code).toBe("sudo_disabled");
    expect(closed.code).toBe(1000);
  });

  test("refuses a target that does not match the exclave's build target", async () => {
    const built = await ctx.buildMockExclave();
    await enableSudo(built.exclave.id);
    const { answer } = await sendEphemeralOp(built.credentials, "sudo.execdDownloadToken", {
      target: "bun-linux-arm64",
    });
    expect(answer.kind).toBe("error");
    expect(answer.code).toBe("bad_request");
    expect(answer.details?.reason).toBe("target_mismatch");
  });

  test("a non-whitelisted pre-HELLO op is a phase violation (1002)", async () => {
    const built = await ctx.buildMockExclave();
    const connection = trackConnection(await connectExclaveTcp(ctx, built.credentials));
    connection.send({
      type: MESSAGE_TYPE.OP,
      opId: 9,
      method: "secrets.list",
      params: {},
      deadlineMs: 30_000,
    });
    const closed = await connection.closed;
    // Exact code and reason: the kernel's phase-violation close for an OP
    // before HELLO (the kernel unit test for this path was removed as a
    // duplicate — this wire-level test now pins the full behavior).
    expect(closed.code).toBe(1002);
    expect(closed.reason).toBe("phase_violation:OP@handshaking");
  });

  test("mints alongside a live admitted session without a 4409 conflict", async () => {
    const built = await ctx.buildMockExclave();
    await enableSudo(built.exclave.id);
    // A normal agent tunnel holds the session slot...
    const { connection: live } = await openExclave(ctx, built.credentials);
    trackConnection(live);

    // ...and the installer's one-shot mint still succeeds on a second connection.
    const { answer } = await sendEphemeralOp(built.credentials, "sudo.execdDownloadToken", {});
    expect(answer.kind).toBe("result");

    // The admitted session is untouched.
    live.send({ type: MESSAGE_TYPE.PING, ts: 5 });
    const pong = (await live.waitFor((m) => isMessage(m, MESSAGE_TYPE.PONG))) as {
      echo: number;
    };
    expect(pong.echo).toBe(5);
  });
});
