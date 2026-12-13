import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  generateKeyPairSync,
  type KeyObject,
} from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { SudoPublicKeyInfo } from "@muzzle/protocol/admin";
import { grantKeysJson as grantKeysJsonFile } from "@muzzle/protocol/daemon-unit";
import {
  SUDO_GRANT_ALGS,
  SUDO_GRANT_DOMAIN_PREFIX,
  SUDO_REQUEST_LIMITS,
  type SudoGrantAlg,
  type SudoGrantEnvelope,
  type SudoGrantPayload,
} from "@muzzle/protocol/sudo";
import type { ServerConfig } from "../../core/config";

/**
 * Grant signing for the sudo gate: one key pair per server, persisted next to
 * the database so restarts keep the `kid` the exclave postures pin. Same
 * fail-closed contract as `core/tls.ts`: a half key pair, an unparseable PEM,
 * a public key that does not belong to its private key or a key of an
 * unsupported algorithm aborts startup naming the files, and algorithm drift
 * between two supported algorithms on a persisted key is kept (stable kid)
 * with a loud one-shot warning.
 *
 * The signing input is `SUDO_GRANT_DOMAIN_PREFIX || payloadB64`, so a grant
 * signature can never be replayed as a signature over any other muzzle
 * payload. `kid = sha256(spkiDer).slice(0, 16)`, `spkiSha256` is the full
 * 64-hex digest. The staged `*NextPath` pair is published and verified but
 * never signs: the two-step rotation swaps it in as `active`.
 */

// `SudoPublicKeyInfo` is the admin REST contract and lives in
// `@muzzle/protocol/admin`; the signer produces and consumes it.

/** Signs `sudo.request` grants and verifies envelopes against the known keys. */
export interface SudoGrantSigner {
  /** The key new grants are signed with. */
  active: SudoPublicKeyInfo;
  /** Staged rotation key (two-step rotation): published, verified, never signs. */
  staged?: SudoPublicKeyInfo;
  signGrant(payload: SudoGrantPayload): SudoGrantEnvelope;
  verifyGrant(envelope: SudoGrantEnvelope): SudoGrantPayload | null;
  publicKeys(): SudoPublicKeyInfo[];
  grantKeysJson(): string;
}

/** Default on-disk names next to the database (like `server-cert.pem` in tls.ts). */
const KEY_FILE_NAME = "sudo-grant-key.pem";
const PUB_FILE_NAME = "sudo-grant-pub.pem";

/**
 * Wire-size cap for one grant envelope (`payloadB64` + `sigB64` together): a
 * grant is one short JSON claim plus a small signature, so anything larger is
 * a corrupt or hostile frame, not a grant. Alias of the shared
 * `SUDO_REQUEST_LIMITS.maxGrantEnvelopeBytes` (the executor enforces the same
 * cap via `EXECD_MAX_GRANT_ENVELOPE_BYTES`).
 */
export const MAX_GRANT_ENVELOPE_BYTES = SUDO_REQUEST_LIMITS.maxGrantEnvelopeBytes;

/** Strict base64url alphabet; `Buffer.from(..., "base64url")` drops anything else silently. */
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

type SudoSigningConfig = Pick<
  ServerConfig,
  | "dbPath"
  | "sudoSigningKeyPath"
  | "sudoSigningPubPath"
  | "sudoSigningKeyNextPath"
  | "sudoSigningPubNextPath"
  | "sudoSigningAlg"
>;

interface SudoKeyPair {
  privateKey: KeyObject;
  publicKey: KeyObject;
}

/**
 * Literal-argument generators (one per algorithm) so each call resolves its own
 * `generateKeyPairSync` overload — a union-typed algorithm argument widens the
 * result to a generic export shape. Same pattern as the ALGORITHMS registry in
 * `@muzzle/protocol/x509`.
 */
const SUDO_KEY_GENERATORS: Record<SudoGrantAlg, () => SudoKeyPair> = {
  ed25519: () => generateKeyPairSync("ed25519"),
  "ml-dsa-65": () => generateKeyPairSync("ml-dsa-65"),
};

/**
 * Reads a key/pub pair from disk and aborts on an unparseable PEM, on a
 * public key that does not belong to that private key, or on a key whose
 * algorithm is not a grant algorithm — otherwise the first failure surfaces
 * as a bare `NO_START_LINE` from the parser or as a late `cryptoSign` error
 * on the first grant, which read like a crypto failure, not a broken file.
 * Algorithm drift between two supported algorithms warns and keeps the pair,
 * like the TLS certificate path: the pinned identity outranks the configured
 * one.
 */
function readSudoKeyPair(
  keyPath: string,
  pubPath: string,
  requestedAlg: SudoGrantAlg,
  hint: string,
): SudoKeyPair {
  const keyPem = readFileSync(keyPath, "utf8");
  const pubPem = readFileSync(pubPath, "utf8");
  let privateKey: KeyObject;
  try {
    privateKey = createPrivateKey({ key: keyPem, format: "pem" });
  } catch {
    throw new Error(`[muzzle-server] ${keyPath} is not a parseable private key. ${hint}`);
  }
  let publicKey: KeyObject;
  try {
    publicKey = createPublicKey({ key: pubPem, format: "pem" });
  } catch {
    throw new Error(`[muzzle-server] ${pubPath} is not a parseable public key. ${hint}`);
  }
  const pubSpki = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const keySpki = Buffer.from(createPublicKey(privateKey).export({ type: "spki", format: "der" }));
  if (!pubSpki.equals(keySpki)) {
    throw new Error(
      `[muzzle-server] ${keyPath} and ${pubPath} are not a matching pair: the public key ` +
        `does not belong to that private key. ${hint}`,
    );
  }
  // Not narrowed to SudoGrantAlg so a third-party key is named truthfully.
  const keyType = publicKey.asymmetricKeyType;
  if (!(SUDO_GRANT_ALGS as readonly string[]).includes(keyType ?? "")) {
    // A configuration error, not drift: the pair could never sign a grant, so
    // it fails closed at startup instead of poisoning `sudoKeyInfo`.
    throw new Error(
      `[muzzle-server] ${keyPath} carries a "${keyType ?? "unknown"}" key, which is not one ` +
        `of the grant algorithms (${SUDO_GRANT_ALGS.join(", ")}): it could never sign a sudo ` +
        `grant. Delete or replace the pair (${keyPath}, ${pubPath}). ${hint}`,
    );
  }
  if (keyType !== requestedAlg) {
    console.warn(
      `[muzzle-server] ${keyPath} already exists with key algorithm "${keyType ?? "unknown"}" ` +
        `but the configured algorithm is "${requestedAlg}"; keeping the existing key so the ` +
        `pinned kid stays stable. To regenerate with "${requestedAlg}", delete both files ` +
        `(${keyPath}, ${pubPath}) and restart.`,
    );
  }
  return { privateKey, publicKey };
}

/** `kid`/`spkiSha256`/SPKI PEM of one public key; the digest is reload-stable. */
function sudoKeyInfo(publicKey: KeyObject): SudoPublicKeyInfo {
  const spkiDer = Buffer.from(publicKey.export({ type: "spki", format: "der" }));
  const spkiSha256 = createHash("sha256").update(spkiDer).digest("hex");
  // Truthful after drift: the kept key reports the algorithm it actually has,
  // so `payload.alg === key.alg` in verifyGrantSignature keeps holding. No
  // fallback to the requested algorithm — an unsupported key type is already
  // rejected by readSudoKeyPair at startup, so this throw is defensive only.
  const keyType = publicKey.asymmetricKeyType;
  if (!(SUDO_GRANT_ALGS as readonly string[]).includes(keyType ?? "")) {
    throw new Error(
      `[muzzle-server] "${keyType ?? "unknown"}" is not a grant algorithm ` +
        `(${SUDO_GRANT_ALGS.join(", ")}).`,
    );
  }
  const alg = keyType as SudoGrantAlg;
  return {
    kid: spkiSha256.slice(0, 16),
    alg,
    pubPem: publicKey.export({ type: "spki", format: "pem" }),
    spkiSha256,
  };
}

/**
 * The active pair from the default location next to the database: read when
 * both files exist, generated (and persisted 0600/0644) when neither does. A
 * half pair on disk is an error, not a regeneration trigger: the new key gets
 * a new kid and breaks the pinned grant identity. `:memory:` databases have
 * no directory to persist to, so the pair lives only in this process.
 */
function resolveDefaultPair(dbPath: string, requestedAlg: SudoGrantAlg): SudoKeyPair {
  if (dbPath === ":memory:") {
    return SUDO_KEY_GENERATORS[requestedAlg]();
  }
  const dbDir = dirname(dbPath);
  const keyPath = join(dbDir, KEY_FILE_NAME);
  const pubPath = join(dbDir, PUB_FILE_NAME);
  const keyExists = existsSync(keyPath);
  const pubExists = existsSync(pubPath);

  if (keyExists !== pubExists) {
    const present = keyExists ? KEY_FILE_NAME : PUB_FILE_NAME;
    const missing = keyExists ? PUB_FILE_NAME : KEY_FILE_NAME;
    throw new Error(
      `[muzzle-server] ${join(dbDir, present)} exists but ${join(dbDir, missing)} does not. ` +
        `Half a key pair is a configuration error, not a reason to generate one: the new key ` +
        `gets a new kid and breaks the pinned grant identity. Delete both ${KEY_FILE_NAME} and ` +
        `${PUB_FILE_NAME} (${dbDir}) to generate a fresh pair, or set both ` +
        `MUZZLE_SUDO_SIGNING_KEY_PATH and MUZZLE_SUDO_SIGNING_PUB_PATH.`,
    );
  }

  if (keyExists) {
    return readSudoKeyPair(
      keyPath,
      pubPath,
      requestedAlg,
      `Delete ${KEY_FILE_NAME} and ${PUB_FILE_NAME} next to the database (${dbDir}) to ` +
        `regenerate the pair, or point MUZZLE_SUDO_SIGNING_KEY_PATH/MUZZLE_SUDO_SIGNING_PUB_PATH ` +
        `at a valid pair.`,
    );
  }

  const generated = SUDO_KEY_GENERATORS[requestedAlg]();
  const keyPem = generated.privateKey.export({ type: "pkcs8", format: "pem" });
  const pubPem = generated.publicKey.export({ type: "spki", format: "pem" });
  mkdirSync(dbDir, { recursive: true });
  writeFileSync(keyPath, keyPem, { mode: 0o600 });
  writeFileSync(pubPath, pubPem, { mode: 0o644 });
  // The write modes above are umask-masked; chmod pins them exactly.
  chmodSync(keyPath, 0o600);
  chmodSync(pubPath, 0o644);
  return generated;
}

/**
 * Verifies one grant envelope against a list of public keys (active + staged).
 * Returns the decoded payload or `null` — every failure mode (non-base64url
 * characters, an oversize envelope, bad JSON, `v !== 1`, unknown kid, alg
 * mismatch, bad signature) is the same answer: the exclave must not run the
 * command. Exported for the unit and contract tests; a future `clients/execd/`
 * mirrors it verbatim.
 */
export function verifyGrantSignature(
  envelope: SudoGrantEnvelope,
  keys: SudoPublicKeyInfo[],
): SudoGrantPayload | null {
  try {
    const { payloadB64, sigB64 } = envelope;
    // Wire hardening before any decoding: `Buffer.from(..., "base64url")`
    // drops characters outside the alphabet silently and `"ascii"` truncates
    // high bits, so both halves are only trusted once they are strict
    // base64url within the size cap.
    if (
      typeof payloadB64 !== "string" ||
      typeof sigB64 !== "string" ||
      !BASE64URL_RE.test(payloadB64) ||
      !BASE64URL_RE.test(sigB64) ||
      Buffer.byteLength(payloadB64, "ascii") + Buffer.byteLength(sigB64, "ascii") >
        MAX_GRANT_ENVELOPE_BYTES
    ) {
      return null;
    }
    const payload = JSON.parse(
      Buffer.from(payloadB64, "base64url").toString("utf8"),
    ) as SudoGrantPayload;
    if (payload.v !== 1) return null;
    const key = keys.find((candidate) => candidate.kid === payload.kid);
    if (key === undefined || payload.alg !== key.alg) return null;
    // The signature covers the envelope's payloadB64 verbatim: re-serialising
    // the payload could shift bytes and would not prove anything.
    const signingInput = Buffer.concat([
      Buffer.from(SUDO_GRANT_DOMAIN_PREFIX, "utf8"),
      Buffer.from(payloadB64, "ascii"),
    ]);
    const valid = cryptoVerify(
      null,
      signingInput,
      createPublicKey({ key: key.pubPem, format: "pem" }),
      Buffer.from(sigB64, "base64url"),
    );
    return valid ? payload : null;
  } catch {
    return null;
  }
}

/**
 * Resolves the grant-signing keys: from `MUZZLE_SUDO_SIGNING_KEY_PATH`/
 * `MUZZLE_SUDO_SIGNING_PUB_PATH` when configured, otherwise a pair persisted
 * next to the database (in-memory for `:memory:`). Both ENV halves, or both
 * files on disk, must exist together — regenerating on a half pair would
 * silently change the kid every exclave posture pins. When the `*NextPath`
 * pair is configured the second key pair loads as `staged`: published and
 * verified, never used to sign, until the rotation promotes it.
 */
export function ensureSudoSigningKeys(config: SudoSigningConfig): SudoGrantSigner {
  if (Boolean(config.sudoSigningKeyPath) !== Boolean(config.sudoSigningPubPath)) {
    const missing = config.sudoSigningKeyPath
      ? "MUZZLE_SUDO_SIGNING_PUB_PATH"
      : "MUZZLE_SUDO_SIGNING_KEY_PATH";
    const present = config.sudoSigningKeyPath ?? config.sudoSigningPubPath;
    throw new Error(
      `[muzzle-server] ${missing} is not set, but its counterpart is ("${present}"). ` +
        `MUZZLE_SUDO_SIGNING_KEY_PATH and MUZZLE_SUDO_SIGNING_PUB_PATH must be set together: ` +
        `a grant key without its public half cannot serve GET /api/sudo/signing-keys, and ` +
        `regenerating a fresh pair would change the kid pinned in the exclave postures.`,
    );
  }
  if (Boolean(config.sudoSigningKeyNextPath) !== Boolean(config.sudoSigningPubNextPath)) {
    const missing = config.sudoSigningKeyNextPath
      ? "MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH"
      : "MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH";
    const present = config.sudoSigningKeyNextPath ?? config.sudoSigningPubNextPath;
    throw new Error(
      `[muzzle-server] ${missing} is not set, but its counterpart is ("${present}"). ` +
        `MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH and MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH must be set ` +
        `together: a staged rotation key is useless without its public half.`,
    );
  }

  const requestedAlg = config.sudoSigningAlg;
  const activePair =
    config.sudoSigningKeyPath && config.sudoSigningPubPath
      ? readSudoKeyPair(
          config.sudoSigningKeyPath,
          config.sudoSigningPubPath,
          requestedAlg,
          "Check MUZZLE_SUDO_SIGNING_KEY_PATH/MUZZLE_SUDO_SIGNING_PUB_PATH.",
        )
      : resolveDefaultPair(config.dbPath, requestedAlg);

  const active = sudoKeyInfo(activePair.publicKey);
  const keys: SudoPublicKeyInfo[] = [active];

  let staged: SudoPublicKeyInfo | undefined;
  if (config.sudoSigningKeyNextPath && config.sudoSigningPubNextPath) {
    const stagedPair = readSudoKeyPair(
      config.sudoSigningKeyNextPath,
      config.sudoSigningPubNextPath,
      requestedAlg,
      "Check MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH/MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH.",
    );
    staged = sudoKeyInfo(stagedPair.publicKey);
    if (staged.kid === active.kid) {
      // `*NextPath` pointing at the active pair would publish one identity
      // twice: a duplicate `kid` in `publicKeys()`/`grantKeysJson()` and a
      // rotation that promotes nothing (F19).
      throw new Error(
        `[muzzle-server] the staged key pair is the active pair (kid ${staged.kid}): ` +
          `a rotation onto a duplicate kid publishes one identity twice. Point ` +
          `MUZZLE_SUDO_SIGNING_KEY_NEXT_PATH/MUZZLE_SUDO_SIGNING_PUB_NEXT_PATH at a ` +
          `freshly generated pair.`,
      );
    }
    keys.push(staged);
  }

  return {
    active,
    ...(staged !== undefined ? { staged } : {}),
    signGrant(payload) {
      const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
      const signingInput = Buffer.concat([
        Buffer.from(SUDO_GRANT_DOMAIN_PREFIX, "utf8"),
        Buffer.from(payloadB64, "ascii"),
      ]);
      const sig = cryptoSign(null, signingInput, activePair.privateKey);
      return { payloadB64, sigB64: sig.toString("base64url") };
    },
    verifyGrant(envelope) {
      return verifyGrantSignature(envelope, keys);
    },
    publicKeys() {
      return [...keys];
    },
    grantKeysJson() {
      // The REST field carries the JSON WITHOUT the trailing newline (the
      // `\n` belongs to the on-disk grant-keys.json file format); the
      // characterization test pins this byte-exactly.
      return grantKeysJsonFile(keys, { trailingNewline: false });
    },
  };
}
