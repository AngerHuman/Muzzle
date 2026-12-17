/**
 * Signaling client: contains only public data (URL, server public key, agent id).
 * It obtains the runtime secret from the signaling server over ECDH, decrypts it
 * in memory, checks the candidate, and zeroizes.
 */

const enc = new TextEncoder();
const b64u = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
const fromB64u = (value: string) => new Uint8Array(Buffer.from(value, "base64url"));

const SIGNAL_URL = process.env.SIGNAL_URL ?? "http://127.0.0.1:8787";
const SERVER_PUB = process.env.SERVER_PUB ?? "";
const AGENT_ID = process.env.AGENT_ID ?? "agent-demo";
const PAUSE_MS = Number(process.env.MUZZLE_PAUSE_MS ?? 0);
const HOLD_MS = Number(process.env.MUZZLE_HOLD_MS ?? 0);

async function main(): Promise<void> {
  if (!SERVER_PUB) throw new Error("SERVER_PUB is required");

  const ecdh = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
    "deriveBits",
  ]);
  const clientPub = b64u(new Uint8Array(await crypto.subtle.exportKey("raw", ecdh.publicKey)));

  const response = await fetch(`${SIGNAL_URL}/signal`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ agentId: AGENT_ID, clientPub }),
  });
  const data = (await response.json()) as {
    ok?: boolean;
    error?: string;
    sessionId?: string;
    expiresAt?: number;
    serverPub?: string;
    iv?: string;
    ciphertext?: string;
    sig?: string;
  };
  if (response.status === 409) {
    console.log("BUSY");
    process.exitCode = 3;
    return;
  }
  if (!response.ok || !data.ok) throw new Error(`signal_failed:${data.error ?? response.status}`);
  if (
    !data.sessionId ||
    !data.expiresAt ||
    !data.serverPub ||
    !data.iv ||
    !data.ciphertext ||
    !data.sig
  ) {
    throw new Error("signal_failed:incomplete");
  }

  const pinned = await crypto.subtle.importKey(
    "raw",
    fromB64u(SERVER_PUB),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  const transcript = `${data.sessionId}|${data.expiresAt}|${clientPub}|${data.serverPub}|${data.iv}|${data.ciphertext}`;
  const valid = await crypto.subtle.verify(
    { name: "Ed25519" },
    pinned,
    fromB64u(data.sig),
    enc.encode(transcript),
  );
  if (!valid) throw new Error("bad_server_signature");

  const serverPub = await crypto.subtle.importKey(
    "raw",
    fromB64u(data.serverPub),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const shared = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: serverPub }, ecdh.privateKey, 256),
  );
  const hkdf = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveBits"]);
  const keyBytes = new Uint8Array(
    await crypto.subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: enc.encode(data.sessionId),
        info: enc.encode("signal-session-v1"),
      },
      hkdf,
      256,
    ),
  );
  const aesKey = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  const plaintext = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: fromB64u(data.iv) },
      aesKey,
      fromB64u(data.ciphertext),
    ),
  );
  if (HOLD_MS > 0) await Bun.sleep(HOLD_MS);
  if (PAUSE_MS > 0) await Bun.sleep(PAUSE_MS);

  const line = (await new Response(Bun.stdin.stream()).text()).trim().split(/\r?\n/)[0] ?? "";
  const input = enc.encode(line);
  let diff = input.length ^ plaintext.length;
  for (let i = 0; i < Math.min(input.length, plaintext.length); i++) {
    diff |= (input[i] ?? 0) ^ (plaintext[i] ?? 0);
  }
  if (diff === 0) {
    console.log("OK");
  } else {
    console.log("NO");
    process.exitCode = 1;
  }

  plaintext.fill(0);
  input.fill(0);
  keyBytes.fill(0);
  shared.fill(0);
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  console.log(JSON.stringify({ ok: false, error: message }));
  process.exitCode = 1;
});
