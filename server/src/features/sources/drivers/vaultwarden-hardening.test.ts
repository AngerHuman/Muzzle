import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { createCipheriv, createHmac, randomBytes } from "node:crypto";
import { VaultwardenDriver } from "./vaultwarden";
import * as vaultCrypto from "./vaultwarden-crypto";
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

describe("VaultwardenDriver key zeroing (CR19-04)", () => {
  test("unlock zeroes the stretched key material and dispose zeroes the unlocked keys", async () => {
    const email = "zero@example.com";
    const password = "pw";
    const { protectedKey } = await unlockedFixture(email, password);
    const mock = await mockVault({
      prelogin: { kdf: 0, kdfIterations: 1_000 },
      profileKey: protectedKey,
      ciphers: [],
      email,
      password,
    });
    // Bun's spyOn intercepts the driver's cross-module calls to the crypto
    // namespace and still calls through, so the argument buffers are the
    // real key material — inspectable after the call.
    const zeroSpy = spyOn(vaultCrypto, "zeroSymmetricKey");
    try {
      const driver = makeDriver(mock.baseUrl, email, password);
      const probe = await driver.probe();
      expect(probe.ok).toBe(true);

      // unlockFromProfile zeroed the stretched master-key material.
      const duringUnlock = zeroSpy.mock.calls.length;
      expect(duringUnlock).toBeGreaterThanOrEqual(1);
      for (const call of zeroSpy.mock.calls) {
        const key = call[0] as SymmetricKey;
        expect(key.encKey.every((b) => b === 0)).toBe(true);
        expect(key.macKey.every((b) => b === 0)).toBe(true);
      }

      // dispose -> clearKeys zeroes the unlocked user key (and org keys).
      driver.dispose();
      expect(zeroSpy.mock.calls.length).toBeGreaterThan(duringUnlock);
      const disposedKey = zeroSpy.mock.calls.at(-1)?.[0] as SymmetricKey;
      expect(disposedKey.encKey.every((b) => b === 0)).toBe(true);
      expect(disposedKey.macKey.every((b) => b === 0)).toBe(true);
    } finally {
      zeroSpy.mockRestore();
    }
  });

  test("a per-item cipher key is zeroed after decode while the shared user key keeps working", async () => {
    const email = "itemkey@example.com";
    const password = "pw";
    const { userKey, protectedKey } = await unlockedFixture(email, password);
    // A modern per-item key: 64-byte symmetric key wrapped under the user key.
    const itemKeyBytes = randomBytes(64);
    const itemKey: SymmetricKey = {
      encKey: itemKeyBytes.subarray(0, 32),
      macKey: itemKeyBytes.subarray(32, 64),
    };
    const revision = "2026-11-30T00:00:00.000Z";
    const cipherWithItemKey = {
      id: "cipher-itemkey",
      type: 1,
      key: encryptType2(itemKeyBytes, userKey),
      name: encryptType2("Item key login", itemKey),
      revisionDate: revision,
      deletedDate: null,
      login: {
        username: encryptType2("itemuser", itemKey),
        password: null,
        totp: null,
        uris: null,
      },
    };
    const cipherPlain = {
      id: "cipher-plain",
      type: 1,
      name: encryptType2("Plain login", userKey),
      revisionDate: revision,
      deletedDate: null,
      login: {
        username: encryptType2("plainuser", userKey),
        password: null,
        totp: null,
        uris: null,
      },
    };
    const mock = await mockVault({
      prelogin: { kdf: 0, kdfIterations: 1_000 },
      profileKey: protectedKey,
      ciphers: [cipherWithItemKey, cipherPlain],
      email,
      password,
    });
    const zeroSpy = spyOn(vaultCrypto, "zeroSymmetricKey");
    try {
      const driver = makeDriver(mock.baseUrl, email, password);
      const listed = await driver.list();
      expect("items" in listed).toBe(true);
      if ("items" in listed) {
        expect(listed.items).toHaveLength(2);
        expect(listed.items.every((item) => item.decryptable)).toBe(true);
      }

      // Both reveals decrypt: the second uses the SHARED user key, so if
      // decodeCipher had zeroed the shared key instead of the owned item
      // key, this reveal would come back undecryptable.
      const first = await driver.reveal({ sourceId: "src_1", ref: "cipher-itemkey" });
      expect("fields" in first && first.fields.username).toBe("itemuser");
      const second = await driver.reveal({ sourceId: "src_1", ref: "cipher-plain" });
      expect("fields" in second && second.fields.username).toBe("plainuser");

      // The owned item key was zeroed after use (every recorded argument
      // buffer is all-zero after its call).
      expect(zeroSpy.mock.calls.length).toBeGreaterThanOrEqual(1);
      for (const call of zeroSpy.mock.calls) {
        const key = call[0] as SymmetricKey;
        expect(key.encKey.every((b) => b === 0)).toBe(true);
        expect(key.macKey.every((b) => b === 0)).toBe(true);
      }
      driver.dispose();
    } finally {
      zeroSpy.mockRestore();
    }
  });
});

describe("VaultwardenDriver PascalCase alias tolerance (CR19-04)", () => {
  test("a PascalCase upstream answer unlocks, lists and reveals identically to camelCase", async () => {
    const email = "pascal@example.com";
    const password = "pw";
    const { userKey, protectedKey } = await unlockedFixture(email, password);
    const revision = "2026-11-30T00:00:00.000Z";
    // The same fixture answer under PascalCase keys — Bitwarden's
    // serializer has shipped both casings across versions, and the driver
    // tolerates either (documented external-format exception).
    const pascalCipher = {
      Id: "cipher-pascal",
      Type: 1,
      Name: encryptType2("Pascal login", userKey),
      RevisionDate: revision,
      DeletedDate: null,
      Login: {
        Username: encryptType2("pascaluser", userKey),
        Password: null,
        Totp: null,
        Uris: [{ Uri: encryptType2("https://pascal.example", userKey) }],
      },
    };
    const server = Bun.serve({
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/identity/accounts/prelogin" && req.method === "POST") {
          return Response.json({ Kdf: 0, KdfIterations: 1_000 });
        }
        if (url.pathname === "/identity/connect/token" && req.method === "POST") {
          return Response.json({ access_token: "tok_pascal", expires_in: 3600 });
        }
        if (req.headers.get("authorization") !== "Bearer tok_pascal") {
          return new Response("unauthorized", { status: 401 });
        }
        if (url.pathname === "/api/sync") {
          return Response.json({ Profile: { Key: protectedKey }, Ciphers: [pascalCipher] });
        }
        if (url.pathname.startsWith("/api/ciphers/")) {
          return Response.json(pascalCipher);
        }
        return new Response("not found", { status: 404 });
      },
    });
    servers.push(server);

    const driver = makeDriver(`http://127.0.0.1:${server.port}`, email, password);
    // Kdf/KdfIterations/Key aliases carry the unlock.
    const probe = await driver.probe();
    expect(probe.ok).toBe(true);

    // Profile/Ciphers/Id/Type/Name/RevisionDate/DeletedDate/Login/Username/
    // Uri aliases carry the list.
    const listed = await driver.list();
    expect("items" in listed).toBe(true);
    if ("items" in listed) {
      expect(listed.items).toHaveLength(1);
      expect(listed.items[0]).toMatchObject({
        externalRef: "cipher-pascal",
        type: "login",
        label: "Pascal login",
        revision,
        updatedAt: revision,
        deletedAt: null,
        decryptable: true,
      });
      expect(listed.items[0]?.fieldPresence).toEqual({
        username: true,
        password: false,
        totp: false,
      });
      expect(listed.items[0]?.uris).toEqual([{ uri: "https://pascal.example" }]);
    }

    const revealed = await driver.reveal({ sourceId: "src_1", ref: "cipher-pascal", revision });
    expect("fields" in revealed).toBe(true);
    if ("fields" in revealed) {
      expect(revealed.fields).toEqual({ username: "pascaluser" });
      expect(revealed.revision).toBe(revision);
    }
    driver.dispose();
  });
});
