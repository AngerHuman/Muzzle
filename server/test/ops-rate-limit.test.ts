import { afterEach, describe, expect, test } from "bun:test";
import { MESSAGE_TYPE } from "@muzzle/wire";
import {
  closeTrackedConnections,
  connectExclave,
  type ErrFrame,
  type OkFrame,
  opResponse,
  sendOp,
  type TcpConnection,
  trackConnection,
  useTestServer,
} from "./helpers";

/**
 * The sliding op-rate window: a rejected frame must neither extend the window
 * nor spend another exclave's budget.
 */

const ctx = useTestServer({ opsLimit: 2, opsWindowMs: 300 });

afterEach(async () => {
  await closeTrackedConnections();
});

async function connect(): Promise<TcpConnection> {
  const { connection } = await connectExclave(ctx);
  return trackConnection(connection);
}

describe("op rate window", () => {
  test("a rejection does not extend the window and the window expires", async () => {
    const connection = await connect();

    sendOp(connection, 1, "secrets.list");
    expect((await opResponse<OkFrame>(connection, 1)).type).toBe(MESSAGE_TYPE.RESULT);
    sendOp(connection, 2, "secrets.list");
    expect((await opResponse<OkFrame>(connection, 2)).type).toBe(MESSAGE_TYPE.RESULT);

    sendOp(connection, 3, "secrets.list");
    const first = await opResponse<ErrFrame>(connection, 3);
    expect(first.code).toBe("rate_limited");
    const firstRetry = Number(first.details?.retryAfterMs);
    expect(firstRetry).toBeGreaterThan(0);

    // Half the window later the same rejected frame must still be limited and
    // its retryAfterMs must have shrunk: the denial itself spent no budget.
    await Bun.sleep(150);
    sendOp(connection, 4, "secrets.list");
    const second = await opResponse<ErrFrame>(connection, 4);
    expect(second.code).toBe("rate_limited");
    const secondRetry = Number(second.details?.retryAfterMs);
    expect(secondRetry).toBeGreaterThan(0);
    expect(secondRetry).toBeLessThan(firstRetry);

    // Both original timestamps have left the window, so the next op passes.
    await Bun.sleep(200);
    sendOp(connection, 5, "secrets.list");
    const afterWindow = await opResponse<OkFrame>(connection, 5);
    expect(afterWindow.type).toBe(MESSAGE_TYPE.RESULT);
  });

  test("exhausting one exclave leaves another exclave unaffected", async () => {
    const first = await connect();
    const second = await connect();

    sendOp(first, 1, "secrets.list");
    await opResponse<OkFrame>(first, 1);
    sendOp(first, 2, "secrets.list");
    await opResponse<OkFrame>(first, 2);
    sendOp(first, 3, "secrets.list");
    expect((await opResponse<ErrFrame>(first, 3)).code).toBe("rate_limited");

    // The second exclave has its own budget keyed by exclave id.
    sendOp(second, 1, "secrets.list");
    const frame = await opResponse<OkFrame>(second, 1);
    expect(frame.type).toBe(MESSAGE_TYPE.RESULT);
  });
});
