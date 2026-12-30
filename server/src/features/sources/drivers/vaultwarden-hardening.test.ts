import { afterEach, describe, expect, test } from "bun:test";
import { createCipheriv, createHmac, randomBytes } from "node:crypto";
import { VaultwardenDriver } from "./vaultwarden";
import { deriveMasterKey, type SymmetricKey, stretchMasterKey } from "./vaultwarden-crypto";

/**
 * T14: driver-level Vaultwarden hardening — a hostile prelogin (absurd KDF
 * iterations, unsupported KDF type) is refused before any derivation, a
 * Type 0 protected key fails the unlock closed, and a revisionDate anomaly
 * never crosses the wire as freshness data.
 */

const servers: Bun.Server<undefined>[] = [];

afterEach(() => {
  for (const server of servers.splice(0)) void server.stop(true);
});

function encryptType2(plaintext: Buffer | string, key: SymmetricKey): string {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.encKey, iv);
  const ct = Buffer.concat([
    cipher.update(typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : plaintext),
    cipher.final(),
  ]);
  const mac = createHmac("sha256", key.macKey).update(iv).update(ct).digest();
  return `2.${iv.toString("base64")}|${ct.toString("base64")}|${mac.toString("base64")}`;
}

/** A Type 0 cipher string: unauthenticated CBC, no MAC (refused since T14). */
function encryptType0(plaintext: Buffer | string, key: SymmetricKey): string {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.encKey, iv);
  const ct = Buffer.concat([
    cipher.update(typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : plaintext),
    cipher.final(),
  ]);
  return `0.${iv.toString("base64")}|${ct.toString("base64")}`;
}

interface MockVault {
  baseUrl: string;
  seen: { tokenRequests: number; preloginBody: unknown };
}

/**
 * A mock Vaultwarden speaking the password grant. `profileKey` and `ciphers`
 * shape the sync answer; `prelogin` shapes the KDF answer.
 */
async function mockVault(options: {
  prelogin: unknown;
  profileKey: string;
  ciphers: unknown[];
  email: string;
  password: string;
}): Promise<MockVault> {
  const seen = { tokenRequests: 0, preloginBody: null as unknown };
  const server = Bun.serve({
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/identity/accounts/prelogin" && req.method === "POST") {
        seen.preloginBody = await req.json();
        return Response.json(options.prelogin);
      }
      if (url.pathname === "/identity/connect/token" && req.method === "POST") {
        seen.tokenRequests += 1;
        return Response.json({ access_token: "tok_t14", expires_in: 3600 });
      }
      if (req.headers.get("authorization") !== "Bearer tok_t14") {
        return new Response("unauthorized", { status: 401 });
      }
      if (url.pathname === "/api/sync") {
        return Response.json({ profile: { key: options.profileKey }, ciphers: options.ciphers });
      }
      if (url.pathname.startsWith("/api/ciphers/")) {
        const id = decodeURIComponent(url.pathname.slice("/api/ciphers/".length));
        const cipher = options.ciphers.find((c) => (c as { id?: string }).id === id);
        if (cipher) return Response.json(cipher);
      }
      return new Response("not found", { status: 404 });
    },
  });
  servers.push(server);
  return { baseUrl: `http://127.0.0.1:${server.port}`, seen };
}

function makeDriver(baseUrl: string, email: string, password: string): VaultwardenDriver {
  return new VaultwardenDriver({
    baseUrl,
    config: { email, masterPassword: password },
    timeoutMs: 5_000,
    outputCapBytes: 1_048_576,
  });
}

/** A valid unlocked user key + its Type 2 protected form under the master key. */
async function unlockedFixture(email: string, password: string) {
  const masterKey = await deriveMasterKey(password, email, { kdf: 0, kdfIterations: 1_000 });
  const stretched = stretchMasterKey(masterKey);
  const userKeyBytes = randomBytes(64);
  const userKey: SymmetricKey = {
    encKey: userKeyBytes.subarray(0, 32),
    macKey: userKeyBytes.subarray(32, 64),
  };
  return { userKey, userKeyBytes, protectedKey: encryptType2(userKeyBytes, stretched) };
}

describe("VaultwardenDriver T14 prelogin hardening", () => {
  test("an absurd kdfIterations count is refused before any derivation or token request", async () => {
    const email = "t14@example.com";
    const mock = await mockVault({
      prelogin: { kdf: 0, kdfIterations: 2 ** 31 },
      profileKey: "unused",
      ciphers: [],
      email,
      password: "pw",
    });
    const driver = makeDriver(mock.baseUrl, email, "pw");
    const probe = await driver.probe();
    expect(probe.ok).toBe(false);
    if (!probe.ok) {
      expect(probe.status).toBe("invalid_response");
      expect(probe.detail).toMatch(/kdfIterations/u);
    }
    // Refused at prelogin: no password derivation, no token request.
    expect(mock.seen.tokenRequests).toBe(0);
    driver.dispose();
  });

  test("an unsupported KDF type is refused cleanly", async () => {
    const email = "t14@example.com";
    const mock = await mockVault({
      prelogin: { kdf: 1, kdfIterations: 1_000 },
      profileKey: "unused",
      ciphers: [],
      email,
      password: "pw",
    });
    const driver = makeDriver(mock.baseUrl, email, "pw");
    const probe = await driver.probe();
    expect(probe.ok).toBe(false);
    if (!probe.ok) expect(probe.detail).toMatch(/KDF type/u);
    expect(mock.seen.tokenRequests).toBe(0);
    driver.dispose();
  });

  test("a Type 0 protected key fails the unlock closed", async () => {
    const email = "t14@example.com";
    const password = "pw";
    const { userKeyBytes, protectedKey } = await unlockedFixture(email, password);
    // Re-encrypt the same key material as Type 0 (no MAC): the unlock must
    // refuse it even though the ciphertext itself is well-formed.
    const masterKey = await deriveMasterKey(password, email, { kdf: 0, kdfIterations: 1_000 });
    const stretched = stretchMasterKey(masterKey);
    const type0Protected = encryptType0(userKeyBytes, stretched);
    expect(type0Protected.startsWith("0.")).toBe(true);
    expect(protectedKey.startsWith("2.")).toBe(true);

    const mock = await mockVault({
      prelogin: { kdf: 0, kdfIterations: 1_000 },
      profileKey: type0Protected,
      ciphers: [],
      email,
      password,
    });
    const driver = makeDriver(mock.baseUrl, email, password);
    const probe = await driver.probe();
    expect(probe.ok).toBe(false);
    if (!probe.ok) expect(probe.status).toBe("upstream_auth");
    driver.dispose();
  });
});

describe("VaultwardenDriver T14 revisionDate anomalies", () => {
  test("an unparseable revisionDate keeps the item visible but undecryptable, with no revision", async () => {
    const email = "t14@example.com";
    const password = "pw";
    const { userKey, protectedKey } = await unlockedFixture(email, password);
    const cipher = {
      id: "cipher-anomaly",
      type: 1,
      name: encryptType2("Prod login", userKey),
      revisionDate: "not-a-date",
      deletedDate: null,
      login: { username: encryptType2("octocat", userKey), password: null, totp: null, uris: null },
    };
    const mock = await mockVault({
      prelogin: { kdf: 0, kdfIterations: 1_000 },
      profileKey: protectedKey,
      ciphers: [cipher],
      email,
      password,
    });
    const driver = makeDriver(mock.baseUrl, email, password);

    const listed = await driver.list();
    expect("items" in listed).toBe(true);
    if ("items" in listed) {
      expect(listed.items).toHaveLength(1);
      expect(listed.items[0]).toMatchObject({
        externalRef: "cipher-anomaly",
        decryptable: false,
        fieldPresence: {},
      });
      expect(listed.items[0]?.revision).toBeUndefined();
      expect(listed.items[0]?.updatedAt).toBeUndefined();
    }

    // Fail-closed on reveal too: no fields cross for an anomalous item.
    const revealed = await driver.reveal({ sourceId: "src_1", ref: "cipher-anomaly" });
    expect("fields" in revealed).toBe(false);
    if (!("fields" in revealed)) expect(revealed.error).toBe("not_decryptable");
    driver.dispose();
  });

  test("a pinned revision fails closed when the fresh cipher no longer carries one", async () => {
    const email = "t14@example.com";
    const password = "pw";
    const { userKey, protectedKey } = await unlockedFixture(email, password);
    const cipher = {
      id: "cipher-pinned",
      type: 1,
      name: encryptType2("Prod login", userKey),
      // No revisionDate at all: the pin cannot be confirmed.
      deletedDate: null,
      login: { username: encryptType2("octocat", userKey), password: null, totp: null, uris: null },
    };
    const mock = await mockVault({
      prelogin: { kdf: 0, kdfIterations: 1_000 },
      profileKey: protectedKey,
      ciphers: [cipher],
      email,
      password,
    });
    const driver = makeDriver(mock.baseUrl, email, password);

    const revealed = await driver.reveal({
      sourceId: "src_1",
      ref: "cipher-pinned",
      revision: "2026-11-30T00:00:00.000Z",
    });
    expect("fields" in revealed).toBe(false);
    if (!("fields" in revealed)) expect(revealed.error).toBe("revision_mismatch");
    driver.dispose();
  });

  test("a matching pinned revision still reveals", async () => {
    const email = "t14@example.com";
    const password = "pw";
    const { userKey, protectedKey } = await unlockedFixture(email, password);
    const revision = "2026-11-30T00:00:00.000Z";
    const cipher = {
      id: "cipher-ok",
      type: 1,
      name: encryptType2("Prod login", userKey),
      revisionDate: revision,
      deletedDate: null,
      login: { username: encryptType2("octocat", userKey), password: null, totp: null, uris: null },
    };
    const mock = await mockVault({
      prelogin: { kdf: 0, kdfIterations: 1_000 },
      profileKey: protectedKey,
      ciphers: [cipher],
      email,
      password,
    });
    const driver = makeDriver(mock.baseUrl, email, password);

    const revealed = await driver.reveal({ sourceId: "src_1", ref: "cipher-ok", revision });
    expect("fields" in revealed).toBe(true);
    if ("fields" in revealed) expect(revealed.fields).toEqual({ username: "octocat" });
    driver.dispose();
  });
});
