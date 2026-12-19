/**
 * The installer's one-shot mTLS token mint.
 *
 * `sudo ./muzzle-mcp --sudo-gate` needs a single-use download token for
 * muzzle-execd (and the grant keys). Instead of a Console-minted token pasted
 * into argv, the installer mints its own: it opens one mTLS connection to the
 * Hub's exclave TCP port with the build-time-embedded client certificate,
 * sends a single `sudo.execdDownloadToken` op as the FIRST frame (the Hub's
 * ephemeral pre-HELLO path — no HELLO, no session slot, so no 4409 conflict
 * while the agent tunnel is live), reads one answer frame and closes.
 *
 * The peer certificate is verified by fingerprint AND SPKI pin inside the
 * dialer (the same identity check the agent channel uses), with the ML-DSA
 * sigalgs override when the embedded certificates need it. The minted token
 * never appears in a URL, argv or log line — it rides only the
 * `Authorization: Bearer` header of the follow-up HTTPS requests.
 */

import { type SudoExecdDownloadTokenResult } from "@muzzle/protocol/sudo";
import { BUILD_TARGETS, type BuildTarget } from "@muzzle/protocol/vocabulary";
import { pinsOfPem } from "@muzzle/protocol/x509";
import { type BunTlsOptions, createBunDialer } from "@muzzle/tunnel/bun";
import { type ConnectedSocket, type ExclaveDialer, ExclavePinError } from "@muzzle/tunnel/exclave";
import {
  Custom,
  IsIn,
  IsNotEmpty,
  IsOptional,
  IsString,
  Matches,
  Validator,
} from "@muzzle/validator";
import {
  Bye,
  decodeFrame,
  ErrorMessage,
  encodeWireMessage,
  Op,
  OpResult,
  type WireFrame,
  WireFrameReader,
  type WireMessage,
} from "@muzzle/wire";
import { caBundle, serverCertFingerprints, serverSpkiPins, sigalgs } from "../channel/identity";
import type { Config } from "../config";

/** The op method the Hub's ephemeral path whitelists for the installer. */
export const EXECD_DOWNLOAD_TOKEN_METHOD = "sudo.execdDownloadToken";

/** Overall deadline of one mint attempt (dial + op + answer). */
export const DEFAULT_MINT_TIMEOUT_MS = 15_000;

/** The token shape the Hub mints (`exd_` + 64 lowercase hex). */
const TOKEN_RE = /^exd_[0-9a-f]{64}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

/** `url` must be token-free: the token rides only the Authorization header. */
function isTokenFreeUrl(value: unknown): boolean {
  return typeof value === "string" && !value.includes("token=");
}

/**
 * The mint answer, validated as a DTO (AGENTS.md): a malformed result is a
 * Hub bug and must surface as one clear error, never as a half-parsed token.
 */
class MintResultDto extends Validator {
  @Matches(TOKEN_RE, "token must look like exd_<64 hex>")
  @IsString("token must be a string")
  token: string;

  @IsIn(BUILD_TARGETS, "target must be a known build target")
  @IsString("target must be a string")
  target: BuildTarget;

  @IsNotEmpty("version must be non-empty")
  @IsString("version must be a string")
  version: string;

  @Matches(SHA256_RE, "sha256 must be a 64-char lowercase hex digest")
  @IsString("sha256 must be a string")
  sha256: string;

  @Custom(isTokenFreeUrl, "url must be token-free (the token rides the Authorization header)")
  @IsString("url must be a string")
  url: string;

  @IsNotEmpty("expiresAt must be non-empty")
  @IsString("expiresAt must be a string")
  expiresAt: string;
}

/** The machine `reason` inside an error frame's `details`, when present. */
class MintErrorDetailsDto extends Validator {
  @IsString()
  @IsOptional()
  reason?: string;
}

/** Test/injection seam: everything socket-related is replaceable. */
export interface MintExecdDownloadTokenDeps {
  /** Dialer seam for tests; production builds the pinned mTLS dialer. */
  dialer?: ExclaveDialer;
  /** Overall deadline; default {@link DEFAULT_MINT_TIMEOUT_MS}. */
  timeoutMs?: number;
}

/** The offline fallback every mint failure points at. */
const OFFLINE_FALLBACK = "use --execd-file <path> (with --execd-sha256) for an offline install";

/** Maps a dial failure to one actionable line; never echoes certificate material. */
function dialFailure(error: unknown): Error {
  if (error instanceof ExclavePinError) {
    return new Error(
      "the Hub's TLS certificate does not match the certificate pinned into this binary " +
        `(pin mismatch). Rebuild the exclave binary against the current Hub certificate, or ${OFFLINE_FALLBACK}.`,
    );
  }
  const message = error instanceof Error ? error.message : String(error);
  return new Error(
    `could not reach the Hub over mTLS (${message}). Check the network and the Hub's exclave ` +
      `TCP port, or ${OFFLINE_FALLBACK}.`,
  );
}

/** Maps a BYE close to one actionable line. */
function byeFailure(bye: Bye): Error {
  switch (bye.code) {
    case 4401:
      return new Error(
        "the Hub does not know this binary's client certificate (4401 invalid_certificate). " +
          `Rebuild/register the exclave, or ${OFFLINE_FALLBACK}.`,
      );
    case 4403:
      return new Error(
        "this exclave is revoked on the Hub (4403); a revoked exclave cannot mint download " +
          `tokens. ${OFFLINE_FALLBACK}.`,
      );
    case 4408:
      return new Error(`the Hub closed the handshake (4408 ${bye.reason}); ${OFFLINE_FALLBACK}.`);
    default:
      return new Error(
        `the Hub closed the connection (${bye.code} ${bye.reason}) before answering the token ` +
          `mint; ${OFFLINE_FALLBACK}.`,
      );
  }
}

/** Maps an op error frame to one actionable line. */
function opErrorFailure(error: ErrorMessage): Error {
  const details = MintErrorDetailsDto.validatePartial(error.details);
  const reason = details.ok ? details.value.reason : undefined;
  const base = `${error.code}${reason === undefined ? "" : ` (${reason})`}: ${error.message}`;
  switch (error.code) {
    case "sudo_disabled":
      return new Error(
        `${base} — enable "Allow sudo" for this exclave in the Console first, then re-run.`,
      );
    case "sudo_unavailable":
      return new Error(`${base} — ${OFFLINE_FALLBACK}.`);
    default:
      return new Error(`${base}; ${OFFLINE_FALLBACK}.`);
  }
}

/**
 * Mints one single-use execd download token over the embedded mTLS
 * credentials. Throws one actionable `Error` per failure class; the token
 * itself is only ever returned to the caller, never logged here.
 */
export async function mintExecdDownloadTokenOverMtls(
  config: Config,
  deps: MintExecdDownloadTokenDeps = {},
): Promise<SudoExecdDownloadTokenResult> {
  const timeoutMs = deps.timeoutMs ?? DEFAULT_MINT_TIMEOUT_MS;
  const host = new URL(config.baseUrl).hostname;

  // The identity material (pins, sigalgs) is only derived when the production
  // dialer is built; an injected dialer (tests) brings its own verification.
  const dialer =
    deps.dialer ??
    (() => {
      const serverCerts = config.serverCerts;
      const pins = serverCerts.map((pem) => pinsOfPem(pem));
      const tlsSigalgs = sigalgs([...serverCerts, config.clientCert]);
      return createBunDialer({
        hostname: host,
        port: config.tcpPort,
        tls: {
          cert: config.clientCert,
          key: config.clientKey,
          // Handshake compatibility anchor; the pin check below is the identity.
          ca: caBundle(serverCerts),
          serverName: host,
          // Bun 1.4.5 omits mldsa65 unless asked — same override the channel uses.
          ...(tlsSigalgs !== undefined ? { sigalgs: tlsSigalgs } : {}),
        } satisfies BunTlsOptions,
        pins: [...serverCertFingerprints(pins)],
        spkiPins: [...serverSpkiPins(pins)],
      });
    })();

  let connected: ConnectedSocket;
  try {
    connected = await dialer.dial(AbortSignal.timeout(timeoutMs));
  } catch (error) {
    throw dialFailure(error);
  }
  const socket = connected.socket;
  const opId = 1;

  return await new Promise<SudoExecdDownloadTokenResult>((resolve, reject) => {
    const reader = new WireFrameReader();
    let settled = false;
    const finish = (run: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      run();
    };
    const timer = setTimeout(() => {
      finish(() => {
        socket.terminate();
        reject(
          new Error(
            `the Hub did not answer the token mint within ${timeoutMs}ms; ${OFFLINE_FALLBACK}.`,
          ),
        );
      });
    }, timeoutMs);

    connected.attach({
      onData(chunk) {
        let frames: WireFrame[];
        try {
          frames = reader.push(chunk);
        } catch (error) {
          finish(() => {
            socket.terminate();
            reject(
              new Error(
                `the Hub sent an unreadable frame (${
                  error instanceof Error ? error.message : String(error)
                }); ${OFFLINE_FALLBACK}.`,
              ),
            );
          });
          return;
        }
        for (const frame of frames) {
          let message: WireMessage;
          try {
            message = decodeFrame(frame);
          } catch {
            // An undecodable frame is not the answer; keep waiting for one.
            continue;
          }
          if (message instanceof OpResult && message.opId === opId) {
            finish(() => {
              socket.end();
              const parsed = MintResultDto.validate(message.result);
              if (!parsed.ok) {
                reject(
                  new Error(
                    `the Hub's token-mint answer was malformed (${parsed.issues[0]?.message ?? "invalid"}); ` +
                      `${OFFLINE_FALLBACK}.`,
                  ),
                );
                return;
              }
              resolve(parsed.value);
            });
            return;
          }
          if (message instanceof ErrorMessage) {
            finish(() => {
              socket.end();
              reject(opErrorFailure(message));
            });
            return;
          }
          if (message instanceof Bye) {
            finish(() => {
              reject(byeFailure(message));
            });
            return;
          }
        }
      },
      onDrain() {
        // One small frame; backpressure cannot build up here.
      },
      onClose() {
        finish(() => {
          reject(
            new Error(
              `the Hub closed the connection before answering the token mint; ${OFFLINE_FALLBACK}.`,
            ),
          );
        });
      },
      onError(error) {
        finish(() => {
          reject(dialFailure(error));
        });
      },
    });

    // The single op frame, sent as the very first frame on the connection.
    const op = Op.build({
      opId,
      method: EXECD_DOWNLOAD_TOKEN_METHOD,
      params: {},
      deadlineMs: timeoutMs,
    });
    let written: number | boolean;
    try {
      written = socket.write(encodeWireMessage(op));
    } catch (error) {
      finish(() => {
        reject(dialFailure(error));
      });
      return;
    }
    if (written === false) {
      finish(() => {
        reject(new Error(`could not send the token-mint request to the Hub; ${OFFLINE_FALLBACK}.`));
      });
    }
  });
}
