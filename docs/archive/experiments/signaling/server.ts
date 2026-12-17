/**
 * Signaling experiment: a mock control plane that authenticates an agent_id,
 * performs ECDH, and returns the runtime secret encrypted under the session key.
 *
 * It deliberately has NO device authentication: the agent_id is public, like a
 * signaling token in a binary. This is the limitation the experiment measures.
 */

const enc = new TextEncoder();
const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");

const PORT = Number(process.env.PORT ?? 0);
const PORT_FILE = process.env.PORT_FILE;
const SECRET = process.env.SECRET ?? "signal-demo-secret";
const AGENT_ID = process.env.AGENT_ID ?? "agent-demo";
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS ?? 5000);
const ADMIN_SECRET = process.env.ADMIN_SECRET ?? "admin-demo";

const signing = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const signingPub = b64u(new Uint8Array(await crypto.subtle.exportKey("raw", signing.publicKey)));

interface Session {
  agentId: string;
  expiresAt: number;
}
const sessions = new Map<string, Session>();
const agentSession = new Map<string, string>();

function activeSession(agentId: string): Session | undefined {
  const id = agentSession.get(agentId);
  if (!id) return undefined;
  const session = sessions.get(id);
  if (!session) return undefined;
  if (Date.now() > session.expiresAt) {
    sessions.delete(id);
    agentSession.delete(agentId);
    return undefined;
  }
  return session;
}

async function handleSignal(request: Request): Promise<Response> {
  let body: { agentId?: string; clientPub?: string };
  try {
    body = (await request.json()) as { agentId?: string; clientPub?: string };
  } catch {
    return Response.json({ ok: false, error: "bad_json" }, { status: 400 });
  }
  if (body.agentId !== AGENT_ID) {
    return Response.json({ ok: false, error: "unknown_agent" }, { status: 403 });
  }
  if (!body.clientPub) {
    return Response.json({ ok: false, error: "missing_client_pub" }, { status: 400 });
  }
  if (activeSession(AGENT_ID)) {
    return Response.json({ ok: false, error: "already_active" }, { status: 409 });
  }

  const clientPub = new Uint8Array(Buffer.from(body.clientPub, "base64url"));
  const clientKey = await crypto.subtle.importKey(
    "raw",
    clientPub,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const ecdh = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ]);
  const serverPub = new Uint8Array(await crypto.subtle.exportKey("raw", ecdh.publicKey));
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: clientKey }, ecdh.privateKey, 256),
  );

  const sessionId = crypto.randomUUID();
  const expiresAt = Date.now() + SESSION_TTL_MS;
  const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  const sessionKeyBytes = new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: enc.encode(sessionId),
        info: enc.encode("signal-session-v1"),
      },
      hkdf,
      256,
    ),
  );
  const aesKey = await crypto.subtle.importKey("raw", sessionKeyBytes, "AES-GCM", false, [
    "encrypt",
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aesKey, enc.encode(SECRET)),
  );

  const transcript = `${sessionId}|${expiresAt}|${body.clientPub}|${b64u(serverPub)}|${b64u(iv)}|${b64u(ciphertext)}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, signing.privateKey, enc.encode(transcript)),
  );

  sessions.set(sessionId, { agentId: AGENT_ID, expiresAt });
  agentSession.set(AGENT_ID, sessionId);
  shared.fill(0);
  sessionKeyBytes.fill(0);

  console.log(`[signal] session=${sessionId.slice(0, 8)} agent=${AGENT_ID} ttl=${SESSION_TTL_MS}`);
  return Response.json({
    ok: true,
    sessionId,
    expiresAt,
    serverPub: b64u(serverPub),
    iv: b64u(iv),
    ciphertext: b64u(ciphertext),
    sig: b64u(sig),
  });
}

async function handle(request: Request): Promise<Response> {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/health") {
    return Response.json({ ok: true, serverPub: signingPub, active: sessions.size });
  }
  if (request.method === "POST" && url.pathname === "/signal") return handleSignal(request);
  if (request.method === "POST" && url.pathname === "/admin/revoke") {
    if (request.headers.get("x-admin-secret") !== ADMIN_SECRET) {
      return Response.json({ ok: false, error: "admin_auth" }, { status: 401 });
    }
    sessions.clear();
    agentSession.clear();
    return Response.json({ ok: true, revoked: true });
  }
  return Response.json({ ok: false, error: "not_found" }, { status: 404 });
}

const server = Bun.serve({ port: PORT, fetch: handle });
if (PORT_FILE) {
  await Bun.write(PORT_FILE, JSON.stringify({ port: server.port, serverPub: signingPub }));
}
console.log(`[signal] listening on :${server.port}`);
console.log(`[signal] agent=${AGENT_ID} ttl_ms=${SESSION_TTL_MS}`);
