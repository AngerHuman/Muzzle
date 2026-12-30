/**
 * The installer's one-shot mTLS token mint: one connection to the Hub's
 * exclave TCP port with the embedded client certificate, a single
 * `sudo.execdDownloadToken` op as the FIRST frame (the Hub's ephemeral
 * pre-HELLO path — no session slot, so no 4409 conflict while the agent
 * tunnel is live), one answer frame, close. The peer certificate is verified
 * by fingerprint AND SPKI pin inside the dialer, with the ML-DSA sigalgs
 * override. The minted token never appears in a URL, argv or log line — it
 * rides only the `Authorization: Bearer` header.
 */

import { EXECD_SIGNATURE_B64_RE } from "@muzzle/protocol/execd-signing";
import { type SudoExecdDownloadTokenResult } from "@muzzle/protocol/sudo";
import { BUILD_TARGETS, type BuildTarget } from "@muzzle/protocol/vocabulary";
import { SHA256_HEX_RE } from "@muzzle/protocol/wire-shapes";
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
/** sha256 digest shape — the shared @muzzle/protocol/wire-shapes SHA256_HEX_RE. */
const SHA256_RE = SHA256_HEX_RE;

/** `url` must be token-free: the token rides only the Authorization header. */
function isTokenFreeUrl(value: unknown): boolean {
  return typeof value === "string" && !value.includes("token=");
}

/** The mint answer, validated as a DTO: a malformed result is a Hub bug, surfaced as one clear error. */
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

  /** T24a: the release signature over the binary bytes; absent on an unsigned release. */
  @Matches(EXECD_SIGNATURE_B64_RE, "signatureB64 must be a base64 Ed25519 signature")
  @IsString("signatureB64 must be a string")
  @IsOptional()
  signatureB64?: string;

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

/** `error.message`, or String(error) for non-Errors. */
const errMsg = (error: unknown): string => (error instanceof Error ? error.message : String(error));

/** One actionable failure line ending with the offline fallback. */
const withFallback = (prefix: string): Error => new Error(`${prefix} ${OFFLINE_FALLBACK}.`);

/** Maps a dial failure to one actionable line; never echoes certificate material. */
function dialFailure(error: unknown): Error {
  if (error instanceof ExclavePinError) {
    return withFallback(
      "the Hub's TLS certificate does not match the certificate pinned into this binary (pin mismatch). Rebuild the exclave binary against the current Hub certificate, or",
    );
  }
  return withFallback(
    `could not reach the Hub over mTLS (${errMsg(error)}). Check the network and the Hub's exclave TCP port, or`,
  );
}

/** Maps a BYE close to one actionable line. */
function byeFailure(bye: Bye): Error {
  switch (bye.code) {
    case 4401:
      return withFallback(
        "the Hub does not know this binary's client certificate (4401 invalid_certificate). Rebuild/register the exclave, or",
      );
    case 4403:
      return withFallback(
        "this exclave is revoked on the Hub (4403); a revoked exclave cannot mint download tokens.",
      );
    case 4408:
      return withFallback(`the Hub closed the handshake (4408 ${bye.reason});`);
    default:
      return withFallback(
        `the Hub closed the connection (${bye.code} ${bye.reason}) before answering the token mint;`,
      );
  }
}

/** Maps an op error frame to one actionable line. */
function opErrorFailure(error: ErrorMessage): Error {
  const details = MintErrorDetailsDto.validatePartial(error.details);
  const reason = details.ok ? details.value.reason : undefined;
  const base = `${error.code}${reason === undefined ? "" : ` (${reason})`}: ${error.message}`;
  if (error.code === "sudo_disabled") {
    return new Error(
      `${base} — enable "Allow sudo" for this exclave in the Console first, then re-run.`,
    );
  }
  return withFallback(error.code === "sudo_unavailable" ? `${base} —` : `${base};`);
}

/** Mints one single-use download token over mTLS; one actionable Error per failure class. */
export async function mintExecdDownloadTokenOverMtls(
  config: Config,
  deps: MintExecdDownloadTokenDeps = {},
): Promise<SudoExecdDownloadTokenResult> {
  const timeoutMs = deps.timeoutMs ?? DEFAULT_MINT_TIMEOUT_MS;
  const host = new URL(config.baseUrl).hostname;

  // Identity material is derived only for the production dialer; an injected dialer brings its own.
  const dialer =
    deps.dialer ??
    (() => {
      // 0.10.10: clientCert/clientKey are optional on Config (enrollment-era
      // binaries carry no embedded key). The installer resolves the identity
      // — embedded legacy credentials or the agent's stored enrollment —
      // before calling the mint, so both are present here; this guard is
      // defense in depth for any other caller.
      const clientCert = config.clientCert;
      const clientKey = config.clientKey;
      if (clientCert === undefined || clientKey === undefined) {
        throw new Error(
          "the execd download token mint needs an mTLS client identity, but the config " +
            "carries none (clientCert/clientKey are both absent); resolve one first " +
            "(channel/enroll.ts resolveStoredIdentity)",
        );
      }
      const serverCerts = config.serverCerts;
      const pins = serverCerts.map((pem) => pinsOfPem(pem));
      const tlsSigalgs = sigalgs([...serverCerts, clientCert]);
      return createBunDialer({
        hostname: host,
        port: config.tcpPort,
        tls: {
          cert: clientCert,
          key: clientKey,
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
        reject(withFallback(`the Hub did not answer the token mint within ${timeoutMs}ms;`));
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
            reject(withFallback(`the Hub sent an unreadable frame (${errMsg(error)});`));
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
                  withFallback(
                    `the Hub's token-mint answer was malformed (${parsed.issues[0]?.message ?? "invalid"});`,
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
        finish(() =>
          reject(withFallback("the Hub closed the connection before answering the token mint;")),
        );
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
      finish(() => reject(withFallback("could not send the token-mint request to the Hub;")));
    }
  });
}
