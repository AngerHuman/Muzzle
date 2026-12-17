/**
 * Secretless client demo — broker side.
 *
 * The broker is the only place where the upstream credential exists. The client
 * never receives it; it only gets a short-lived, scoped, revocable session key.
 *
 * This is a runnable model of the architecture described in
 * docs/secretless-binary.md. It is deliberately small and dependency-free.
 */

const enc = new TextEncoder();

const b64u = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");
const fromB64u = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, "base64url"));

function json(data: unknown, status = 200): Response {
  return Response.json(data, {
    status,
    headers: { "cache-control": "no-store" },
  });
}

function fail(status: number, error: string, extra: Record<string, unknown> = {}): Response {
  return json({ ok: false, error, ...extra }, status);
}

const PORT = Number(process.env.PORT ?? 8787);
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS ?? 15 * 60 * 1000);
const PAIRING_TTL_MS = Number(process.env.PAIRING_TTL_MS ?? 2 * 60 * 1000);
const CLOCK_SKEW_MS = Number(process.env.CLOCK_SKEW_MS ?? 30 * 1000);
const SESSION_BUDGET = Number(process.env.SESSION_BUDGET ?? 100);
const PORT_FILE = process.env.PORT_FILE;

// Server-side only. In production this comes from Vault / KMS / an HSM and is
// never logged or returned. It is kept here only to make the demo self-contained.
const UPSTREAM_SECRET = process.env.UPSTREAM_SECRET ?? "demo-upstream-secret-change-me";
const ADMIN_SECRET = process.env.ADMIN_SECRET ?? crypto.randomUUID();

const ALLOWED_ACTIONS = new Set(["media.stats", "worker.list", "tracker.search"]);

interface Session {
  key: Uint8Array;
  expiresAt: number;
  revoked: boolean;
  nonces: Set<string>;
  requests: number;
}

const sessions = new Map<string, Session>();
const pairingCodes = new Map<string, number>();

function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

async function deriveSessionKey(shared: Uint8Array, sessionId: string): Promise<Uint8Array> {
  const ikm = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: enc.encode(sessionId),
      info: enc.encode("muzzle-session-v1"),
    },
    ikm,
    256,
  );
  return new Uint8Array(bits);
}

async function hmac(key: Uint8Array, message: string): Promise<Uint8Array> {
  const imported = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", imported, enc.encode(message)));
}

async function loadSigningKey(): Promise<CryptoKeyPair> {
  const pkcs8 = process.env.SERVER_KEY_PKCS8;
  const rawPublic = process.env.SERVER_PUB;
  if (pkcs8 && rawPublic) {
    const privateKey = await crypto.subtle.importKey(
      "pkcs8",
      fromB64u(pkcs8),
      { name: "Ed25519" },
      false,
      ["sign"],
    );
    const publicKey = await crypto.subtle.importKey(
      "raw",
      fromB64u(rawPublic),
      { name: "Ed25519" },
      true,
      ["verify"],
    );
    return { privateKey, publicKey };
  }
  return crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
}

const signingKey = await loadSigningKey();
const signingPublicKey = b64u(
  new Uint8Array(await crypto.subtle.exportKey("raw", signingKey.publicKey)),
);

const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 symbols, no I/O/0/1

function newPairingCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  let code = "";
  for (const byte of bytes) code += CODE_ALPHABET[byte % CODE_ALPHABET.length];
  return code;
}

function isAdmin(request: Request): boolean {
  const provided = request.headers.get("x-admin-secret") ?? "";
  return timingSafeEqual(enc.encode(provided), enc.encode(ADMIN_SECRET));
}

async function readJson<T>(request: Request): Promise<T | undefined> {
  try {
    return (await request.json()) as T;
  } catch {
    return undefined;
  }
}

/**
 * The only place where the upstream credential is used. In a real broker this
 * would be an HTTP call with `Authorization: Bearer ${UPSTREAM_SECRET}` or an
 * HSM/KMS sign operation. The credential is never put into the response.
 */
async function callUpstream(action: string, args: unknown): Promise<Record<string, unknown>> {
  // A real broker would do:
  //   await fetch(upstreamUrl, { headers: { authorization: `Bearer ${UPSTREAM_SECRET}` } })
  // Here we only build the header to show that the credential is applied on the
  // broker side. It is never returned, logged, or put into the response body.
  const upstreamHeaders = new Headers();
  upstreamHeaders.set("authorization", `Bearer ${UPSTREAM_SECRET}`);

  return {
    provider: action.split(".")[0],
    action,
    args: args ?? null,
    upstream_status: 200,
    upstream_auth: upstreamHeaders.has("authorization") ? "server-side" : "none",
    data: { items: 42, note: "demo response; the upstream credential stayed on the broker" },
  };
}

async function handlePair(request: Request): Promise<Response> {
  const body = await readJson<{ code?: string; clientPub?: string }>(request);
  if (!body?.code || !body.clientPub) return fail(400, "missing_code_or_client_pub");

  const codeExpiry = pairingCodes.get(body.code);
  if (!codeExpiry || codeExpiry < Date.now()) {
    pairingCodes.delete(body.code);
    return fail(401, "invalid_pairing_code");
  }
  pairingCodes.delete(body.code); // single use, even if the rest fails

  let clientPublicBytes: Uint8Array;
  try {
    clientPublicBytes = fromB64u(body.clientPub);
  } catch {
    return fail(400, "bad_client_pub");
  }
  if (clientPublicBytes.length !== 65) return fail(400, "bad_client_pub");

  const clientPublicKey = await crypto.subtle.importKey(
    "raw",
    clientPublicBytes,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );

  const ephemeral = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ]);
  const serverPublicBytes = new Uint8Array(
    await crypto.subtle.exportKey("raw", ephemeral.publicKey),
  );
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: clientPublicKey },
      ephemeral.privateKey,
      256,
    ),
  );

  const sessionId = crypto.randomUUID();
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const transcript = `${sessionId}|${expiresAt}|${body.clientPub}|${b64u(serverPublicBytes)}`;
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, signingKey.privateKey, enc.encode(transcript)),
  );

  const key = await deriveSessionKey(shared, sessionId);
  shared.fill(0);

  sessions.set(sessionId, {
    key,
    expiresAt,
    revoked: false,
    nonces: new Set(),
    requests: 0,
  });

  console.log(`[broker] paired session=${sessionId.slice(0, 8)}… ttl_ms=${SESSION_TTL_MS}`);

  return json({
    ok: true,
    sessionId,
    expiresAt,
    serverPub: b64u(serverPublicBytes),
    sig: b64u(signature),
  });
}

async function handleExec(request: Request): Promise<Response> {
  const sessionId = request.headers.get("x-session") ?? "";
  const nonce = request.headers.get("x-nonce") ?? "";
  const timestamp = Number(request.headers.get("x-ts") ?? "");
  const macHeader = request.headers.get("x-mac") ?? "";
  const rawBody = await request.text();

  const session = sessions.get(sessionId);
  if (!session) return fail(401, "unknown_session");
  if (session.revoked) return fail(403, "revoked");
  if (Date.now() > session.expiresAt) {
    session.key.fill(0);
    sessions.delete(sessionId);
    return fail(401, "expired");
  }
  if (session.requests >= SESSION_BUDGET) return fail(429, "budget_exhausted");
  if (!nonce || !Number.isFinite(timestamp) || Math.abs(Date.now() - timestamp) > CLOCK_SKEW_MS) {
    return fail(401, "bad_timestamp");
  }

  let providedMac: Uint8Array;
  try {
    providedMac = fromB64u(macHeader);
  } catch {
    return fail(401, "bad_mac");
  }

  const expectedMac = await hmac(session.key, `${sessionId}|${nonce}|${timestamp}|${rawBody}`);
  if (!timingSafeEqual(expectedMac, providedMac)) return fail(401, "bad_mac");

  // Replay check happens after the MAC: an unauthenticated caller cannot probe
  // which nonces exist.
  if (session.nonces.has(nonce)) return fail(409, "replay");
  session.nonces.add(nonce);
  session.requests += 1;

  let body: { action?: unknown; args?: unknown };
  try {
    body = JSON.parse(rawBody) as { action?: unknown; args?: unknown };
  } catch {
    return fail(400, "bad_json");
  }
  if (typeof body.action !== "string" || !ALLOWED_ACTIONS.has(body.action)) {
    return fail(403, "action_not_allowed");
  }

  const result = await callUpstream(body.action, body.args);
  console.log(
    `[broker] exec session=${sessionId.slice(0, 8)}… action=${body.action} requests=${session.requests}`,
  );
  return json({ ok: true, action: body.action, result });
}

async function handle(request: Request): Promise<Response> {
  const url = new URL(request.url);

  if (request.method === "GET" && url.pathname === "/health") {
    return json({ ok: true, serverPub: signingPublicKey });
  }

  if (request.method === "POST" && url.pathname === "/admin/pairing-code") {
    if (!isAdmin(request)) return fail(401, "admin_auth_required");
    const code = newPairingCode();
    const expiresAt = Date.now() + PAIRING_TTL_MS;
    pairingCodes.set(code, expiresAt);
    console.log(`[broker] pairing code issued expires_in_ms=${PAIRING_TTL_MS}`);
    return json({ ok: true, code, expiresAt });
  }

  if (request.method === "POST" && url.pathname === "/admin/revoke") {
    if (!isAdmin(request)) return fail(401, "admin_auth_required");
    const body = await readJson<{ sessionId?: string }>(request);
    if (!body?.sessionId) return fail(400, "missing_session_id");
    const session = sessions.get(body.sessionId);
    if (!session) return fail(404, "unknown_session");
    session.revoked = true;
    session.key.fill(0);
    console.log(`[broker] revoked session=${body.sessionId.slice(0, 8)}…`);
    return json({ ok: true, revoked: body.sessionId });
  }

  if (request.method === "POST" && url.pathname === "/pair") return handlePair(request);
  if (request.method === "POST" && url.pathname === "/exec") return handleExec(request);

  return fail(404, "not_found");
}

const server = Bun.serve({ port: PORT, fetch: handle });

if (PORT_FILE) {
  await Bun.write(PORT_FILE, JSON.stringify({ port: server.port, serverPub: signingPublicKey }));
}

console.log(`[broker] listening on http://127.0.0.1:${server.port}`);
console.log(`[broker] server_pub=${signingPublicKey}`);
console.log(
  `[broker] ttl_ms=${SESSION_TTL_MS} pairing_ttl_ms=${PAIRING_TTL_MS} budget=${SESSION_BUDGET}`,
);
console.log("[broker] upstream credential: server-side only (not in responses)");
