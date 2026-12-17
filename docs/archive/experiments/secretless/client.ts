/**
 * Secretless client demo.
 *
 * The binary contains only public values (broker URL, broker public key) and
 * receives the one-time pairing code at runtime. It never contains the upstream
 * credential. A successful run obtains a short-lived session key, bound to an
 * ephemeral ECDH keypair, and uses it to MAC one or more requests.
 *
 * Modes (MUZZLE_MODE):
 *   exec    one request (default)
 *   replay  send the exact same request twice (second must be rejected)
 *   tamper  flip one MAC byte (must be rejected)
 *   repeat  send MUZZLE_REPEAT distinct requests in one session (budget test)
 *   delay   wait MUZZLE_DELAY_MS before exec (expiry/revoke test)
 */

const enc = new TextEncoder();

const b64u = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");
const fromB64u = (value: string): Uint8Array => new Uint8Array(Buffer.from(value, "base64url"));

const env = (name: string): string | undefined => process.env[name];

function required(name: string): string {
  const value = env(name);
  if (!value) throw new Error(`missing_env:${name}`);
  return value;
}

async function hkdf(shared: Uint8Array, sessionId: string): Promise<Uint8Array> {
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

interface Session {
  sessionId: string;
  expiresAt: number;
  key: Uint8Array;
}

async function pair(baseUrl: string, serverPublicKey: string, code: string): Promise<Session> {
  const clientKeyPair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const clientPublic = b64u(
    new Uint8Array(await crypto.subtle.exportKey("raw", clientKeyPair.publicKey)),
  );

  const response = await fetch(`${baseUrl}/pair`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ code, clientPub: clientPublic }),
  });
  const data = (await response.json()) as {
    ok?: boolean;
    error?: string;
    sessionId?: string;
    expiresAt?: number;
    serverPub?: string;
    sig?: string;
  };
  if (!response.ok || !data.ok) throw new Error(`pair_failed:${data.error ?? response.status}`);
  if (!data.sessionId || !data.expiresAt || !data.serverPub || !data.sig) {
    throw new Error("pair_failed:incomplete_response");
  }

  const pinnedKey = await crypto.subtle.importKey(
    "raw",
    fromB64u(serverPublicKey),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  const transcript = `${data.sessionId}|${data.expiresAt}|${clientPublic}|${data.serverPub}`;
  const valid = await crypto.subtle.verify(
    { name: "Ed25519" },
    pinnedKey,
    fromB64u(data.sig),
    enc.encode(transcript),
  );
  if (!valid) throw new Error("bad_server_signature");

  const serverPublic = await crypto.subtle.importKey(
    "raw",
    fromB64u(data.serverPub),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: serverPublic },
      clientKeyPair.privateKey,
      256,
    ),
  );
  const key = await hkdf(shared, data.sessionId);
  shared.fill(0);

  return { sessionId: data.sessionId, expiresAt: data.expiresAt, key };
}

interface ExecRequest {
  headers: Record<string, string>;
  body: string;
}

async function buildExec(session: Session, action: string): Promise<ExecRequest> {
  const nonce = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const timestamp = Date.now();
  const body = JSON.stringify({ action, args: {} });
  const mac = await hmac(session.key, `${session.sessionId}|${nonce}|${timestamp}|${body}`);
  return {
    headers: {
      "content-type": "application/json",
      "x-session": session.sessionId,
      "x-nonce": nonce,
      "x-ts": String(timestamp),
      "x-mac": b64u(mac),
    },
    body,
  };
}

async function send(
  baseUrl: string,
  request: ExecRequest,
): Promise<{ status: number; body: unknown }> {
  const response = await fetch(`${baseUrl}/exec`, {
    method: "POST",
    headers: request.headers,
    body: request.body,
  });
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    body = { raw: await response.text() };
  }
  return { status: response.status, body };
}

async function main(): Promise<void> {
  const baseUrl = env("MUZZLE_URL") ?? "http://127.0.0.1:8787";
  const serverPublicKey = required("MUZZLE_SERVER_PUB");
  const pairingCode = required("MUZZLE_PAIR_CODE");
  const action = env("MUZZLE_ACTION") ?? "media.stats";
  const mode = env("MUZZLE_MODE") ?? "exec";
  const delayMs = Number(env("MUZZLE_DELAY_MS") ?? 0);
  const repeat = Math.max(1, Number(env("MUZZLE_REPEAT") ?? 1));
  const sessionFile = env("MUZZLE_SESSION_FILE");

  const session = await pair(baseUrl, serverPublicKey, pairingCode);

  // Only for tests: the session id is public, not a credential.
  if (sessionFile) await Bun.write(sessionFile, session.sessionId);

  try {
    if (mode === "delay") await Bun.sleep(delayMs);

    if (mode === "replay") {
      const request = await buildExec(session, action);
      const first = await send(baseUrl, request);
      const second = await send(baseUrl, request);
      console.log(JSON.stringify({ mode, sessionId: session.sessionId, first, second }));
      if (second.status !== 409) process.exitCode = 1;
      return;
    }

    if (mode === "tamper") {
      const request = await buildExec(session, action);
      const mac = fromB64u(request.headers["x-mac"] ?? "");
      mac[0] = (mac[0] ?? 0) ^ 0xff;
      request.headers["x-mac"] = b64u(mac);
      const result = await send(baseUrl, request);
      console.log(
        JSON.stringify({
          mode,
          sessionId: session.sessionId,
          status: result.status,
          body: result.body,
        }),
      );
      if (result.status !== 401) process.exitCode = 1;
      return;
    }

    if (mode === "repeat") {
      const results = [];
      for (let i = 0; i < repeat; i++)
        results.push(await send(baseUrl, await buildExec(session, action)));
      console.log(JSON.stringify({ mode, sessionId: session.sessionId, results }));
      return;
    }

    const result = await send(baseUrl, await buildExec(session, action));
    console.log(
      JSON.stringify({
        mode,
        sessionId: session.sessionId,
        status: result.status,
        body: result.body,
      }),
    );
    if (result.status !== 200) process.exitCode = 1;
  } finally {
    session.key.fill(0);
  }
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.log(JSON.stringify({ ok: false, error: message }));
  process.exitCode = 1;
});
