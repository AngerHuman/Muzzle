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
  type WireCloseCode,
  WireFrameReader,
} from "@muzzle/wire";
import type { Config } from "../config";
import { mintExecdDownloadTokenOverMtls } from "./mtls-mint";

/**
 * The one-shot mTLS mint against a fake dialer: the fake socket answers the
 * written Op with scripted wire frames, pinning the request/answer contract
 * (method, single op, result validation, error mapping, close) without TLS.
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
 * A dialer whose socket answers each written frame with the scripted responses
 * (on a later tick, like a real socket); `closeOnWrite` closes on first write.
 */
function fakeDialer(
  respond: (op: RecordedOp) => Uint8Array[],
  options: { recorded?: RecordedOp[]; dialError?: Error; closeOnWrite?: boolean } = {},
): ExclaveDialer {
  const recorded = options.recorded ?? [];
  return {
    async dial(): Promise<ConnectedSocket> {
      if (options.dialError !== undefined) throw options.dialError;
      let hooks: SocketHooks | null = null;
      const socket: ByteSocket = {
        write(chunk) {
          if (options.closeOnWrite === true) {
            queueMicrotask(() => hooks?.onClose(false));
            return chunk.length;
          }
          const frames = new WireFrameReader().push(chunk);
          for (const frame of frames) {
            const message = decodeFrame(frame);
            if (message instanceof Op) {
              const { method, params, opId } = message;
              const op: RecordedOp = { method, params, opId };
              recorded.push(op);
              queueMicrotask(() => {
                for (const response of respond(op)) hooks?.onData(response);
              });
            }
          }
          return chunk.length;
        },
        end: () => queueMicrotask(() => hooks?.onClose(false)),
        terminate: () => queueMicrotask(() => hooks?.onClose(true)),
      };
      return {
        socket,
        attach: (h) => {
          hooks = h;
        },
      };
    },
  };
}

function resultFrame(result: unknown, opId = 1): Uint8Array {
  return encodeWireMessage(OpResult.build({ opId, result, durationMs: 1 }));
}

/** One scripted Hub answer (or dial failure) for the rejection table. */
type Script =
  | { kind: "error"; code: string; message: string; reason: string }
  | { kind: "bye"; code: WireCloseCode; reason: string }
  | { kind: "result"; result: unknown }
  | { kind: "silence" }
  | { kind: "close" }
  | { kind: "dialError"; error: Error };

const errorScript = (code: string, message: string, reason: string): Script => ({
  kind: "error",
  code,
  message,
  reason,
});

function dialerFor(script: Script): ExclaveDialer {
  if (script.kind === "dialError") return fakeDialer(() => [], { dialError: script.error });
  if (script.kind === "close") return fakeDialer(() => [], { closeOnWrite: true });
  return fakeDialer((op) => {
    switch (script.kind) {
      case "error":
        return [
          encodeWireMessage(
            ErrorMessage.build({
              opId: op.opId,
              code: script.code,
              message: script.message,
              retryable: false,
              details: { reason: script.reason },
            }),
          ),
        ];
      case "bye":
        return [encodeWireMessage(Bye.build({ code: script.code, reason: script.reason }))];
      case "result":
        return [resultFrame(script.result, op.opId)];
      case "silence":
        return [];
    }
  });
}

describe("mintExecdDownloadTokenOverMtls", () => {
  test("sends one sudo.execdDownloadToken op as the first frame and returns the validated result", async () => {
    const recorded: RecordedOp[] = [];
    const dialer = fakeDialer((op) => [resultFrame(VALID_RESULT, op.opId)], { recorded });

    const result = await mintExecdDownloadTokenOverMtls(CONFIG, { dialer });

    expect(result).toEqual(VALID_RESULT);
    expect(recorded).toHaveLength(1);
    expect(recorded[0]?.method).toBe("sudo.execdDownloadToken");
    expect(recorded[0]?.params).toEqual({});
  });

  test("carries the release signature (T24a) through the validated result", async () => {
    // A well-formed base64 Ed25519 signature shape (88 chars, "==" padding).
    const signatureB64 = `${"A".repeat(86)}==`;
    const dialer = fakeDialer(
      (op) => [resultFrame({ ...VALID_RESULT, signatureB64 }, op.opId)],
      {},
    );
    const result = await mintExecdDownloadTokenOverMtls(CONFIG, { dialer });
    expect(result.signatureB64).toBe(signatureB64);
  });

  const REJECTION_CASES: {
    name: string;
    script: Script;
    timeoutMs?: number;
    expect: RegExp;
  }[] = [
    {
      name: "maps a sudo_disabled error frame to the enable-first guidance",
      script: errorScript("sudo_disabled", "sudo disabled", "disabled"),
      expect: /Allow sudo/,
    },
    {
      name: "maps a sudo_unavailable error frame to the offline fallback",
      script: errorScript("sudo_unavailable", "exclave revoked", "revoked"),
      expect: /--execd-file/,
    },
    {
      name: "maps a 4403 BYE to the revoked message",
      script: { kind: "bye", code: 4403, reason: "revoked" },
      expect: /revoked/,
    },
    {
      name: "maps a 4401 BYE to the unknown-certificate message",
      script: { kind: "bye", code: 4401, reason: "invalid_certificate" },
      expect: /4401/,
    },
    {
      name: "rejects a malformed result (wrong token shape)",
      script: { kind: "result", result: { ...VALID_RESULT, token: "not-a-token" } },
      expect: /malformed/,
    },
    {
      name: "rejects a malformed signatureB64 (T24a)",
      script: { kind: "result", result: { ...VALID_RESULT, signatureB64: "not-a-signature" } },
      expect: /malformed/,
    },
    {
      name: "rejects a result whose url carries the token (token-free contract)",
      script: {
        kind: "result",
        result: { ...VALID_RESULT, url: `/api/execd/download?token=${TOKEN}` },
      },
      expect: /token-free/,
    },
    {
      name: "maps a pin mismatch on dial to the certificate guidance",
      script: { kind: "dialError", error: new ExclavePinError("TLS certificate pin mismatch") },
      expect: /pin mismatch/,
    },
    {
      name: "maps a network dial failure to the reachability guidance",
      script: { kind: "dialError", error: new Error("connection refused") },
      expect: /could not reach the Hub over mTLS/,
    },
    {
      name: "times out when the Hub never answers",
      script: { kind: "silence" },
      timeoutMs: 50,
      expect: /did not answer/,
    },
    {
      name: "rejects when the connection closes before any answer",
      script: { kind: "close" },
      expect: /closed the connection/,
    },
  ];

  for (const c of REJECTION_CASES) {
    test(c.name, async () => {
      const deps = {
        dialer: dialerFor(c.script),
        ...(c.timeoutMs === undefined ? {} : { timeoutMs: c.timeoutMs }),
      };
      await expect(mintExecdDownloadTokenOverMtls(CONFIG, deps)).rejects.toThrow(c.expect);
    });
  }
});
