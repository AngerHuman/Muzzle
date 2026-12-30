/**
 * Client-side CSR enrollment (0.10.10 T24b, `docs/design/self-update.md`).
 *
 * Pre-0.10.10 the Hub minted the exclave's mTLS keypair at build time and
 * embedded the private key into the compiled binary — a cloned artifact was a
 * stolen identity. Now the binary carries no key: on first start it generates
 * its own keypair, sends a PKCS#10 CSR (CN = exclave id) to
 * `POST /api/exclaves/:id/enroll` authenticated with the enrollment token
 * embedded in the artifact, and the Hub issues the client certificate, signed
 * with the Hub's own TLS key. The private key never leaves the host.
 *
 * Identity resolution order (`resolveClientIdentity`):
 *
 *   1. embedded legacy credentials (config.clientCert/clientKey) — untouched;
 *   2. a stored identity from a previous run (`identity-cert.pem` /
 *      `identity-key.pem` in the runtime dir), validated before use;
 *   3. a fresh enrollment against the pinned Hub certificate — over HTTPS by
 *      default (loopback http for local dev); 0.10.11 adds the explicit
 *      `MUZZLE_ENROLL_ALLOW_HTTP` opt-in for HTTP inside an already-encrypted
 *      private network (Tailscale/WireGuard), warned about at enrollment time.
 *
 * Everything here fails closed: an issued certificate is verified (CN, key
 * match, issuance signature against the pinned server cert, validity window)
 * BEFORE it is trusted or stored, a malformed Hub answer stores nothing, and
 * key material is never logged. The stored files are written owner-only
 * (0600) through one atomic temp+fsync+rename helper.
 *
 * `resolveStoredIdentity` is the read-only variant for the root installer
 * (`--sudo-gate`): embedded credentials or a valid stored identity, else
 * null — never network, never writes (root must not write the agent's
 * runtime dir).
 */

import { createPublicKey, randomUUID, X509Certificate } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";
import { createCsr } from "@muzzle/protocol/x509";
import { IsBoolean, IsString, Matches, Validator } from "@muzzle/validator";
import { type Config, parseEnrollAllowHttp } from "../config";
import { runtimePaths } from "../update/paths";
import { clientCertCn } from "./identity";

/** File names of the stored identity inside the runtime dir. */
export const IDENTITY_CERT_FILE = "identity-cert.pem";
export const IDENTITY_KEY_FILE = "identity-key.pem";
/** The key algorithm a fresh enrollment asks the Hub to certify. */
export const DEFAULT_ENROLL_ALGORITHM = "ml-dsa-65";

/** Overall deadline of one enrollment HTTP request. */
const ENROLL_TIMEOUT_MS = 30_000;

/** The resolved mTLS identity and where it came from. */
export interface ClientIdentity {
  clientCert: string;
  clientKey: string;
  source: "embedded" | "stored" | "enrolled";
}

/** Test/injection seams: the fetch, the env, the clock and the logger. */
export interface ResolveIdentityDeps {
  fetchFn?: typeof fetch;
  env?: Record<string, string | undefined>;
  now?: () => Date;
  log?: (msg: string) => void;
}

/** The Hub's enrollment answer, validated as a DTO before anything is trusted. */
class EnrollResponseDto extends Validator {
  @Matches(/-----BEGIN CERTIFICATE-----/u, "certificate must be a PEM certificate")
  @IsString("certificate must be a string")
  certificate: string;

  @Matches(/^[0-9a-f]{64}$/u, "fingerprint must be 64 lowercase hex characters")
  @IsString("fingerprint must be a string")
  fingerprint: string;

  @IsString("issuedAt must be a string")
  issuedAt: string;

  @IsString("expiresAt must be a string")
  expiresAt: string;

  @IsBoolean("rotation must be a boolean")
  rotation: boolean;
}

/**
 * The scheme gate of the installer's `assertSudoGateHubScheme`
 * (sudo-gate/index.ts), repeated here as a local equivalent: this module must
 * not import the sudo-gate package (the agent channel and the root installer
 * stay separate), and the enrollment fetch is pinned the same way (CA anchor,
 * `redirect: "error"`), so the missing piece is the same scheme rule — https
 * only, with loopback as the explicit local dev opt-in.
 *
 * 0.10.11 adds one more explicit opt-in: plain http for ANY host is allowed
 * only when `allowHttp` is true (the embedded `MUZZLE_EMBED_ENROLL_ALLOW_HTTP`
 * build flag or the runtime env `MUZZLE_ENROLL_ALLOW_HTTP`) — the case of a
 * Hub reached over HTTP inside an already-encrypted private network
 * (Tailscale/WireGuard, e.g. `http://muzzle`), which the https-only gate
 * disconnected after the 0.10.10 self-update. The default stays fail-closed.
 * Returns how the URL passed so the caller can warn on the opt-in path.
 */
type EnrollHubScheme = "https" | "loopback-http" | "opt-in-http";

function assertEnrollHubScheme(url: string, allowHttp = false): EnrollHubScheme {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error(`refusing to enroll against a hub address that is not an absolute URL: ${url}`);
  }
  if (parsed.protocol === "https:") return "https";
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/gu, "");
  const loopback =
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host === "::1" ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/u.test(host);
  if (parsed.protocol === "http:" && loopback) return "loopback-http";
  if (parsed.protocol === "http:" && allowHttp) return "opt-in-http";
  throw new Error(
    `refusing to enroll against ${parsed.origin}: the hub URL must be https ` +
      "(plain http is only allowed for loopback dev setups, or behind the explicit " +
      "MUZZLE_ENROLL_ALLOW_HTTP opt-in for already-encrypted private networks)",
  );
}

/** `MUZZLE_REENROLL` truthy values force a fresh enrollment over any stored identity. */
function reenrollRequested(env: Record<string, string | undefined>): boolean {
  const raw = env.MUZZLE_REENROLL?.trim().toLowerCase();
  return raw === "1" || raw === "true" || raw === "yes";
}

/** `error.message`, or String(error) for non-Errors. */
const errMsg = (error: unknown): string => (error instanceof Error ? error.message : String(error));

/** The SPKI DER of a PEM public/private key or certificate — the key-match comparison currency. */
function spkiDerOf(keyPem: string): Buffer {
  return Buffer.from(createPublicKey(keyPem).export({ type: "spki", format: "der" }));
}

/** `Date.parse` of an X509Certificate validity string; NaN when unparseable. */
function certTime(value: string): number {
  return Date.parse(value);
}

/**
 * Validates a certificate against the identity it claims: it must parse, its
 * subject CN must be the exclave id, and the certified key must be the given
 * private key. `verifyIssuers` additionally requires the issuance signature to
 * verify against AT LEAST ONE of the listed pinned server certificates (the
 * just-issued cert; a stored cert was already verified when it was issued) —
 * trying every pin, not only the primary, so enrollment keeps working
 * mid-Hub-TLS-rotation when the Hub already serves the next certificate while
 * the binary pins [current, next]. `requireValidFrom` additionally requires
 * `validFrom <= now` (the just-issued cert; a stored cert only needs to not be
 * expired — it was inside its window when stored).
 * Returns true only when every check passes; any parse/verify failure is
 * false — the caller decides whether that means "re-enroll" (agent) or "no
 * identity" (installer).
 */
function validateIdentityCert(
  clientCert: string,
  clientKey: string,
  exclaveId: string,
  now: Date,
  options: { verifyIssuers: readonly string[]; requireValidFrom: boolean },
): boolean {
  try {
    const cert = new X509Certificate(clientCert);
    if (clientCertCn(clientCert) !== exclaveId) return false;
    const certSpki = Buffer.from(cert.publicKey.export({ type: "spki", format: "der" }));
    if (!certSpki.equals(spkiDerOf(clientKey))) return false;
    if (options.verifyIssuers.length > 0) {
      const issuedByPinnedHub = options.verifyIssuers.some((issuerPem) => {
        try {
          return cert.verify(createPublicKey(issuerPem));
        } catch {
          return false;
        }
      });
      if (!issuedByPinnedHub) return false;
    }
    const validFrom = certTime(cert.validFrom);
    const validTo = certTime(cert.validTo);
    const nowMs = now.getTime();
    if (Number.isNaN(validFrom) || Number.isNaN(validTo)) return false;
    if (nowMs > validTo) return false;
    if (options.requireValidFrom && validFrom > nowMs) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Loads and validates the stored identity files. Read-only: unreadable or
 * invalid files yield null (the agent re-enrolls over them; the installer
 * reports no identity). Never throws, never writes, never touches network.
 */
function loadStoredIdentity(
  certPath: string,
  keyPath: string,
  exclaveId: string,
  now: Date,
): ClientIdentity | null {
  try {
    if (!existsSync(certPath) || !existsSync(keyPath)) return null;
    const clientCert = readFileSync(certPath, "utf8");
    const clientKey = readFileSync(keyPath, "utf8");
    if (
      !validateIdentityCert(clientCert, clientKey, exclaveId, now, {
        verifyIssuers: [],
        requireValidFrom: false,
      })
    ) {
      return null;
    }
    return { clientCert, clientKey, source: "stored" };
  } catch {
    return null;
  }
}

/**
 * Writes one owner-only file atomically: a temp file in the same directory
 * (opened `wx` 0600 so a pre-existing path cannot be clobbered), written,
 * fsynced and closed, then renamed over the target and chmod 0600 (the rename
 * preserves the temp file's mode; the chmod defeats any umask surprise).
 * Exported so the installer's own writes and tests share one implementation.
 */
export function writeOwnerOnlyFile(path: string, content: string): void {
  const tempPath = `${path}.tmp-${randomUUID()}`;
  try {
    const fd = openSync(tempPath, "wx", 0o600);
    try {
      writeSync(fd, content);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tempPath, path);
    chmodSync(path, 0o600);
  } catch (error) {
    // Best-effort temp cleanup; the original error is what the caller sees.
    try {
      unlinkSync(tempPath);
    } catch {
      // Already renamed away or never created — nothing to clean.
    }
    throw error;
  }
}

/**
 * Resolves the mTLS identity this session will dial with: embedded legacy
 * credentials, else a valid stored identity, else a fresh CSR enrollment
 * against the Hub (which stores the issued certificate owner-only for the
 * next start). Throws an actionable Error when no identity can be obtained.
 */
export async function resolveClientIdentity(
  config: Config,
  deps: ResolveIdentityDeps = {},
): Promise<ClientIdentity> {
  const env = deps.env ?? process.env;
  const now = deps.now ?? (() => new Date());
  const log = deps.log;

  // 1. Embedded legacy identity wins, untouched (no parse, no network).
  if (config.clientCert && config.clientKey) {
    return { clientCert: config.clientCert, clientKey: config.clientKey, source: "embedded" };
  }

  // 2. No embedded identity and no exclave id: there is nothing to enroll for.
  if (config.exclaveId === "") {
    throw new Error(
      "no embedded client identity and no exclave id: rebuild the binary with " +
        "MUZZLE_EMBED_EXCLAVE_ID (and MUZZLE_EMBED_ENROLL_TOKEN), or set CLIENT_CERT " +
        "and CLIENT_KEY for a legacy embedded identity",
    );
  }

  const paths = runtimePaths(config.exclaveId, env);
  const certPath = join(paths.dir, IDENTITY_CERT_FILE);
  const keyPath = join(paths.dir, IDENTITY_KEY_FILE);

  // 3. A stored identity from a previous run — unless a re-enrollment was
  //    explicitly requested. Invalid or unreadable files fall through to a
  //    fresh enrollment, which overwrites them.
  if (!reenrollRequested(env)) {
    const stored = loadStoredIdentity(certPath, keyPath, config.exclaveId, now());
    if (stored !== null) return stored;
  }

  // 4. Enrollment. The token rides ONLY the Authorization header — never a
  //    URL, never a log line.
  const token = config.enrollToken;
  if (token === undefined || token === "") {
    throw new Error(
      "no enrollment token: this binary carries no embedded client identity and no " +
        "enrollment token (MUZZLE_EMBED_ENROLL_TOKEN). Rebuild it with an enrollment " +
        "token, or set CLIENT_CERT and CLIENT_KEY for a legacy embedded identity",
    );
  }
  // 0.10.11: the explicit HTTP-enrollment opt-in — the embedded build flag
  // carried in the config, or the runtime env. Either enables plain-http
  // enrollment for non-loopback hosts; the default stays fail-closed.
  const enrollAllowHttp =
    (config.enrollAllowHttp ?? false) || parseEnrollAllowHttp(env.MUZZLE_ENROLL_ALLOW_HTTP);
  const hubScheme = assertEnrollHubScheme(config.baseUrl, enrollAllowHttp);
  if (hubScheme === "opt-in-http") {
    // Non-secret warning: no token, no URL — just the fact that the enrollment
    // credential and CSR travel unencrypted and why that is acceptable here.
    log?.(
      "[muzzle-exclave] WARNING: enrolling over plain HTTP (explicit MUZZLE_ENROLL_ALLOW_HTTP " +
        "opt-in): the enrollment token and CSR travel unencrypted. Only safe inside an " +
        "already-encrypted private network (Tailscale/WireGuard) — never on plaintext internet.",
    );
  }

  const csr = createCsr({ cn: config.exclaveId, algorithm: DEFAULT_ENROLL_ALGORITHM });
  const baseUrl = config.baseUrl.replace(/\/+$/u, "");
  const url = `${baseUrl}/api/exclaves/${config.exclaveId}/enroll`;
  const fetchFn = deps.fetchFn ?? fetch;

  let response: Response;
  try {
    response = await fetchFn(url, {
      method: "POST",
      redirect: "error",
      signal: AbortSignal.timeout(ENROLL_TIMEOUT_MS),
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ csr: csr.csrPem }),
      // The Hub is self-signed with a pinned certificate: trust exactly the
      // PEMs the binary was built with, never the system store.
      tls: { ca: config.serverCerts },
    });
  } catch (error) {
    throw new Error(`enrollment request to the Hub failed (${errMsg(error)})`);
  }
  if (response.status !== 200) {
    // Status only — the body and the token never echo into an error.
    throw new Error(`enrollment failed: the Hub answered status ${response.status}`);
  }

  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new Error("enrollment failed: the Hub's answer was not valid JSON");
  }
  const parsed = EnrollResponseDto.validate(body);
  if (!parsed.ok) {
    throw new Error(
      `enrollment failed: the Hub's answer was malformed (${parsed.issues[0]?.message ?? "invalid"})`,
    );
  }
  const enrollment = parsed.value;

  // 5. Verify the issued certificate BEFORE trusting it: it must parse, name
  //    this exclave, certify the very key generated above, carry an issuance
  //    signature from ANY pinned Hub certificate (the primary pin or a
  //    rotation pin — mid-rotation the Hub may already serve the next
  //    certificate) and be inside its validity window. Any failure stores
  //    nothing.
  const issuerPins = [...new Set([config.serverCert, ...config.serverCerts])];
  if (
    !validateIdentityCert(enrollment.certificate, csr.keyPem, config.exclaveId, now(), {
      verifyIssuers: issuerPins,
      requireValidFrom: true,
    })
  ) {
    throw new Error(
      "enrollment failed: the Hub's issued certificate did not verify (wrong subject, " +
        "key mismatch, bad issuance signature or outside its validity window) — nothing was stored",
    );
  }

  // 6. Store atomically, owner-only: the directory 0700 (chmod after mkdir
  //    defeats the umask), the key file first, then the certificate. Key
  //    material is never logged.
  mkdirSync(paths.dir, { recursive: true, mode: 0o700 });
  chmodSync(paths.dir, 0o700);
  writeOwnerOnlyFile(keyPath, csr.keyPem);
  writeOwnerOnlyFile(certPath, enrollment.certificate);
  log?.(`enrolled a fresh client identity for ${config.exclaveId} (stored 0600 in ${paths.dir})`);

  return { clientCert: enrollment.certificate, clientKey: csr.keyPem, source: "enrolled" };
}

/**
 * The read-only variant for the root installer (`--sudo-gate`): embedded
 * legacy credentials, else a valid stored identity, else null. NEVER network,
 * NEVER writes — root must not write the agent's runtime dir; an operator who
 * needs the installer to mint over mTLS starts the agent once first, and the
 * agent enrolls and stores its identity 0600 agent-owned.
 */
export function resolveStoredIdentity(
  config: Config,
  deps: ResolveIdentityDeps = {},
): ClientIdentity | null {
  if (config.clientCert && config.clientKey) {
    return { clientCert: config.clientCert, clientKey: config.clientKey, source: "embedded" };
  }
  if (config.exclaveId === "") return null;
  const env = deps.env ?? process.env;
  const now = deps.now ?? (() => new Date());
  const paths = runtimePaths(config.exclaveId, env);
  return loadStoredIdentity(
    join(paths.dir, IDENTITY_CERT_FILE),
    join(paths.dir, IDENTITY_KEY_FILE),
    config.exclaveId,
    now(),
  );
}
