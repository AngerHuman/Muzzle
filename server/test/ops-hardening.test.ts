import { Database } from "bun:sqlite";
import { afterEach, describe, expect, test } from "bun:test";
import { join } from "node:path";
import { MESSAGE_TYPE } from "@muzzle/wire";
import {
  closeTrackedConnections,
  type ErrFrame,
  isMessage,
  type OkFrame,
  connectExclave as openTestExclave,
  opResponse,
  sendOp,
  type TcpConnection,
  TEST_OP_DEADLINE_MS,
  type TestContext,
  trackConnection,
  useTestServer,
  waitFor,
} from "./helpers";

/**
 * Admission-order and scope-normalisation hardening for ops:
 * rate gate before validation, fail-closed `allowed_bins`, shared reveal
 * mapping, trim parity with REST and the args/command limits.
 */

const ctx = useTestServer({ opsLimit: 3, opsWindowMs: 60_000 });

afterEach(async () => {
  await closeTrackedConnections();
});

async function createSecret(body: Record<string, unknown>): Promise<string> {
  const key = (body.key as string | undefined) ?? `op_${crypto.randomUUID().slice(0, 8)}`;
  // 0.10.8 T22: new secrets default to approval-ON and a deny-all exclave
  // scope. These tests exercise admission/scope hardening, so they opt out
  // explicitly: approval off in the body, legacy-style access after create.
  const response = await ctx.api("/api/secrets", {
    method: "POST",
    body: JSON.stringify({ ...body, key, requireApproval: false }),
  });
  expect(response.status).toBe(201);
  updateSecretRow(dbPath(ctx), key, "exclave_scope", "all");
  return key;
}

async function connectExclave(): Promise<TcpConnection> {
  const { connection } = await openTestExclave(ctx);
  return trackConnection(connection);
}

function errFrames(connection: TcpConnection): ErrFrame[] {
  return connection.messages.filter((message): message is ErrFrame =>
    isMessage(message, MESSAGE_TYPE.ERROR),
  );
}

function updateSecretRow(dbPath: string, key: string, column: string, value: string): void {
  const db = new Database(dbPath);
  try {
    db.query(`UPDATE secrets SET ${column} = ? WHERE key = ?`).run(value, key);
  } finally {
    db.close();
  }
}

function dbPath(target: TestContext): string {
  return join(target.dir, "muzzle.db");
}

describe("ops admission hardening", () => {
  test("malformed op frames consume the rate window and the next op is rate_limited", async () => {
    const connection = await connectExclave();

    for (let index = 0; index < 3; index += 1) {
      // `params: null` is malformed for the handler, but the frame is still
      // charged against the window (the rate gate runs before admission).
      connection.send({
        type: MESSAGE_TYPE.OP,
        opId: index + 1,
        method: "secrets.list",
        params: null,
        deadlineMs: TEST_OP_DEADLINE_MS,
      });
    }

    await waitFor(
      () => errFrames(connection).filter((frame) => frame.code === "bad_request").length === 3,
    );

    sendOp(connection, 4, "secrets.list");
    const frame = await opResponse<ErrFrame>(connection, 4);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("rate_limited");
    expect(typeof frame.details?.retryAfterMs).toBe("number");
  });

  test("a corrupt allowed_bins column fails closed with scope_corrupt", async () => {
    const key = await createSecret({
      value: "scope-corrupt-value",
      modes: { plain: false, inject: true, browser: false },
      allowedBins: ["sh"],
    });
    updateSecretRow(dbPath(ctx), key, "allowed_bins", "not-json");

    const connection = await connectExclave();
    sendOp(connection, 1, "secrets.inject", { key, env: { TOKEN: "value" }, command: "sh" });

    const frame = await opResponse<ErrFrame>(connection, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("server_error");
    expect(frame.details?.reason).toBe("scope_corrupt");
    expect(frame.details?.scope).toBe("bins");
    expect(JSON.stringify(frame)).not.toContain("value");
    expect(JSON.stringify(frame)).not.toContain("scope-corrupt-value");
  });

  test("0.10.8 T22: an empty allowed_bins array is deny-all however it is serialised", async () => {
    const key = await createSecret({
      value: "spaced-empty-value",
      modes: { plain: false, inject: true, browser: false },
      allowedBins: ["sh"],
    });
    updateSecretRow(dbPath(ctx), key, "allowed_bins", "[ ]");

    const connection = await connectExclave();
    sendOp(connection, 1, "secrets.inject", { key, env: { TOKEN: "value" }, command: "curl" });

    // Fail-closed: an empty list used to mean "no restriction"; it now denies.
    const frame = await opResponse<ErrFrame>(connection, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("bin_not_allowed");
    expect(JSON.stringify(frame)).not.toContain("spaced-empty-value");
  });

  test("a path command is rejected when an allow-list exists", async () => {
    const key = await createSecret({
      value: "path-command-value",
      modes: { plain: false, inject: true, browser: false },
      allowedBins: ["sh"],
    });
    const connection = await connectExclave();

    sendOp(connection, 1, "secrets.inject", {
      key,
      env: { TOKEN: "value" },
      command: "/tmp/evil/sh",
    });

    const frame = await opResponse<ErrFrame>(connection, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.ERROR);
    expect(frame.code).toBe("bin_not_allowed");
    expect(frame.details?.command).toBe("/tmp/evil/sh");
    expect(JSON.stringify(frame)).not.toContain("path-command-value");
  });

  test("command and args limits are 1024 chars and 128 items", async () => {
    const key = await createSecret({
      value: "limits-value",
      modes: { plain: false, inject: true, browser: false },
      allowedBins: [],
    });
    const connection = await connectExclave();

    sendOp(connection, 1, "secrets.inject", {
      key,
      env: { TOKEN: "value" },
      command: "sh",
      args: Array.from({ length: 129 }, () => "arg"),
    });
    const tooManyArgs = await opResponse<ErrFrame>(connection, 1);
    expect(tooManyArgs.code).toBe("bad_request");

    sendOp(connection, 2, "secrets.inject", {
      key,
      env: { TOKEN: "value" },
      command: "a".repeat(1025),
    });
    const longCommand = await opResponse<ErrFrame>(connection, 2);
    expect(longCommand.code).toBe("bad_request");
  });

  test("ops trim the key like the REST validator", async () => {
    const key = await createSecret({
      value: "trim-parity-value",
      modes: { plain: true, inject: false, browser: false },
    });
    const connection = await connectExclave();

    sendOp(connection, 1, "secrets.get", { key: `  ${key}  ` });
    const frame = await opResponse<OkFrame>(connection, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.RESULT);
    expect(frame.result.value).toBe("trim-parity-value");
  });

  test("secrets.list exposes the non-secret note but never the payload value", async () => {
    const key = await createSecret({
      value: "noted-secret-value",
      note: "http://192.0.2.10:8096",
      modes: { plain: false, inject: true, browser: false },
    });
    const connection = await connectExclave();

    sendOp(connection, 1, "secrets.list", {});
    const frame = await opResponse<OkFrame>(connection, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.RESULT);

    const listing = frame.result as { secrets?: Array<Record<string, unknown>> };
    const entry = (listing.secrets ?? []).find((item) => item.key === key);
    expect(entry?.note).toBe("http://192.0.2.10:8096");
    expect(JSON.stringify(frame)).not.toContain("noted-secret-value");
  });
});
