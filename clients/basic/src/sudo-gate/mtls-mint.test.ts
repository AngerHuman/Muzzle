import { describe, expect, test } from "bun:test";
import type { SudoExecdDownloadTokenResult } from "@muzzle/protocol/sudo";
import type { ByteSocket, SocketHooks } from "@muzzle/tunnel";
import { type ConnectedSocket, type ExclaveDialer, ExclavePinError } from "@muzzle/tunnel/exclave";
import {
  Bye,
  decodeFrame,
  ErrorMessage,
  encodeWireMessage,
  Op,
  OpResult,
  WireFrameReader,
} from "@muzzle/wire";
import type { Config } from "../config";
import { EXECD_DOWNLOAD_TOKEN_METHOD, mintExecdDownloadTokenOverMtls } from "./mtls-mint";

/**
 * The one-shot mTLS mint against a fake dialer: the fake socket answers the
 * written Op frame with scripted wire frames, so the whole request/answer
 * contract (method name, single op, result validation, error mapping, close
 * handling) is pinned without a real TLS socket.
 */

const CONFIG: Config = {
  baseUrl: "https://hub.test:8081",
  exclaveId: "ex_b9b8d009",
  tcpPort: 8443,
  clientCert: "cert",
  clientKey: "key",
  serverCert: "pin",
  serverCerts: ["pin"],
  execdSocketPath: "/run/muzzle/exec.sock",
  execdVersionAllowed: "*",
  version: "0.2.0",
};

const TOKEN = `exd_${"a".repeat(64)}`;

const VALID_RESULT: SudoExecdDownloadTokenResult = {
  token: TOKEN,
  target: "bun-linux-x64",
  version: "2.0.0",
  sha256: "b".repeat(64),
  url: "/api/execd/download",
  expiresAt: "2026-01-01T00:10:00.000Z",
};

/** Every Op frame the fake socket was written. */
interface RecordedOp {
  method: string;
  params: unknown;
  opId: number;
}

/**
 * A dialer whose socket answers each written frame with the scripted
 * responses (delivered on a later tick, like a real socket).
 */
function fakeDialer(
  respond: (op: RecordedOp) => Uint8Array[],
  options: { recorded?: RecordedOp[]; dialError?: Error } = {},
): ExclaveDialer {
  const recorded = options.recorded ?? [];
  return {
    async dial(): Promise<ConnectedSocket> {
      if (options.dialError !== undefined) throw options.dialError;
      let hooks: SocketHooks | null = null;
      const socket: ByteSocket = {
        write(chunk) {
          const frames = new WireFrameReader().push(chunk);
          for (const frame of frames) {
            const message = decodeFrame(frame);
            if (message instanceof Op) {
              const op: RecordedOp = {
                method: message.method,
                params: message.params,
                opId: message.opId,
              };
              recorded.push(op);
              queueMicrotask(() => {
                for (const response of respond(op)) hooks?.onData(response);
              });
            }
          }
          return chunk.length;
        },
        end() {
          queueMicrotask(() => hooks?.onClose(false));
        },
        terminate() {
          queueMicrotask(() => hooks?.onClose(true));
        },
      };
      return {
        socket,
        attach(h) {
          hooks = h;
        },
      };
    },
  };
}

function resultFrame(result: unknown, opId = 1): Uint8Array {
  return encodeWireMessage(OpResult.build({ opId, result, durationMs: 1 }));
}

describe("mintExecdDownloadTokenOverMtls", () => {
  test("sends one sudo.execdDownloadToken op as the first frame and returns the validated result", async () => {
    const recorded: RecordedOp[] = [];
    const dialer = fakeDialer((op) => [resultFrame(VALID_RESULT, op.opId)], { recorded });

    const result = await mintExecdDownloadTokenOverMtls(CONFIG, { dialer });

    expect(result).toEqual(VALID_RESULT);
    expect(recorded).toHaveLength(1);
    expect(recorded[0]?.method).toBe(EXECD_DOWNLOAD_TOKEN_METHOD);
    expect(recorded[0]?.method).toBe("sudo.execdDownloadToken");
    expect(recorded[0]?.params).toEqual({});
  });

  test("maps a sudo_disabled error frame to the enable-first guidance", async () => {
    const dialer = fakeDialer((op) => [
      encodeWireMessage(
        ErrorMessage.build({
          opId: op.opId,
          code: "sudo_disabled",
          message: "sudo disabled",
          retryable: false,
          details: { reason: "disabled" },
        }),
      ),
    ]);

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer })).rejects.toThrow(/Allow sudo/);
  });

  test("maps a sudo_unavailable error frame to the offline fallback", async () => {
    const dialer = fakeDialer((op) => [
      encodeWireMessage(
        ErrorMessage.build({
          opId: op.opId,
          code: "sudo_unavailable",
          message: "exclave revoked",
          retryable: false,
          details: { reason: "revoked" },
        }),
      ),
    ]);

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer })).rejects.toThrow(
      /--execd-file/,
    );
  });

  test("maps a 4403 BYE to the revoked message", async () => {
    const dialer = fakeDialer(() => [
      encodeWireMessage(Bye.build({ code: 4403, reason: "revoked" })),
    ]);

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer })).rejects.toThrow(/revoked/);
  });

  test("maps a 4401 BYE to the unknown-certificate message", async () => {
    const dialer = fakeDialer(() => [
      encodeWireMessage(Bye.build({ code: 4401, reason: "invalid_certificate" })),
    ]);

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer })).rejects.toThrow(/4401/);
  });

  test("rejects a malformed result (wrong token shape)", async () => {
    const dialer = fakeDialer((op) => [
      resultFrame({ ...VALID_RESULT, token: "not-a-token" }, op.opId),
    ]);

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer })).rejects.toThrow(/malformed/);
  });

  test("rejects a result whose url carries the token (token-free contract)", async () => {
    const dialer = fakeDialer((op) => [
      resultFrame({ ...VALID_RESULT, url: `/api/execd/download?token=${TOKEN}` }, op.opId),
    ]);

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer })).rejects.toThrow(/token-free/);
  });

  test("maps a pin mismatch on dial to the certificate guidance", async () => {
    const dialer = fakeDialer(() => [], {
      dialError: new ExclavePinError("TLS certificate pin mismatch"),
    });

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer })).rejects.toThrow(
      /pin mismatch/,
    );
  });

  test("maps a network dial failure to the reachability guidance", async () => {
    const dialer = fakeDialer(() => [], { dialError: new Error("connection refused") });

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer })).rejects.toThrow(
      /could not reach the Hub over mTLS/,
    );
  });

  test("times out when the Hub never answers", async () => {
    const dialer = fakeDialer(() => []);

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer, timeoutMs: 50 })).rejects.toThrow(
      /did not answer/,
    );
  });

  test("rejects when the connection closes before any answer", async () => {
    const dialer: ExclaveDialer = {
      async dial(): Promise<ConnectedSocket> {
        let hooks: SocketHooks | null = null;
        const socket: ByteSocket = {
          write() {
            queueMicrotask(() => hooks?.onClose(false));
            return 0;
          },
          end() {},
          terminate() {},
        };
        return {
          socket,
          attach(h) {
            hooks = h;
          },
        };
      },
    };

    await expect(mintExecdDownloadTokenOverMtls(CONFIG, { dialer })).rejects.toThrow(
      /closed the connection/,
    );
  });
});
