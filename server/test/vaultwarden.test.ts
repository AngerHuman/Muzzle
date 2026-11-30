import { describe, expect, test } from "bun:test";
import { createCipheriv, createHmac, randomBytes } from "node:crypto";
import { VaultwardenDriver } from "../src/features/sources/drivers/vaultwarden";
import {
  deriveMasterKey,
  stretchMasterKey,
  type SymmetricKey,
} from "../src/features/sources/drivers/vaultwarden-crypto";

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

describe("VaultwardenDriver (direct HTTP + E2EE)", () => {
  test("authenticates, unlocks symmetric key, lists metadata, and reveals decrypted fields", async () => {
    const email = "test@example.com";
    const password = "correct-horse-battery-staple";
    const kdfIterations = 10_000;

    // Build a real Bitwarden ProtectedSymmetricKey + encrypted login cipher
    const masterKey = deriveMasterKey(password, email, { kdf: 0, kdfIterations });
    const stretched = stretchMasterKey(masterKey);
    const userKeyBytes = randomBytes(64);
    const userKey: SymmetricKey = {
      encKey: userKeyBytes.subarray(0, 32),
      macKey: userKeyBytes.subarray(32, 64),
    };
    const protectedKey = encryptType2(userKeyBytes, stretched);

    const encryptedCipher = {
      id: "cipher-123",
      type: 1,
      name: encryptType2("Prod GitHub", userKey),
      revisionDate: "2026-11-30T00:00:00.000Z",
      deletedDate: null,
      login: {
        username: encryptType2("octocat", userKey),
        password: encryptType2("ghp_super_secret_token", userKey),
        totp: null,
        uris: [{ uri: encryptType2("https://github.com/login", userKey), match: 1 }],
      },
    };

    const mockServer = Bun.serve({
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/identity/connect/token" && req.method === "POST") {
          const body = await req.text();
          if (!body.includes("client_id=user.test") || !body.includes("client_secret=sec-123")) {
            return Response.json({ error: "invalid_client" }, { status: 401 });
          }
          return Response.json({ access_token: "tok_abc", expires_in: 3600 });
        }
        if (url.pathname === "/identity/accounts/prelogin" && req.method === "POST") {
          return Response.json({ kdf: 0, kdfIterations });
        }
        if (req.headers.get("authorization") !== "Bearer tok_abc") {
          return new Response("unauthorized", { status: 401 });
        }
        if (url.pathname === "/api/sync") {
          return Response.json({
            profile: { key: protectedKey },
            ciphers: [encryptedCipher],
          });
        }
        if (url.pathname === "/api/ciphers/cipher-123") {
          return Response.json(encryptedCipher);
        }
        return new Response("not found", { status: 404 });
      },
    });

    process.env.TEST_VW_CLIENT_ID = "user.test";
    process.env.TEST_VW_CLIENT_SECRET = "sec-123";
    process.env.TEST_VW_MASTER_PW = password;

    try {
      const driver = new VaultwardenDriver({
        baseUrl: `http://127.0.0.1:${mockServer.port}`,
        config: {
          email,
          clientIdEnv: "TEST_VW_CLIENT_ID",
          clientSecretEnv: "TEST_VW_CLIENT_SECRET",
          masterPasswordEnv: "TEST_VW_MASTER_PW",
        },
        timeoutMs: 5_000,
        outputCapBytes: 1_048_576,
      });

      const probe = await driver.probe();
      expect(probe.ok).toBe(true);
      expect(probe.status).toBe("unlocked");

      const listed = await driver.list();
      expect("items" in listed).toBe(true);
      if ("items" in listed) {
        expect(listed.items).toHaveLength(1);
        expect(listed.items[0]?.externalRef).toBe("cipher-123");
        expect(listed.items[0]?.label).toBe("Prod GitHub");
        expect(listed.items[0]?.fieldPresence).toEqual({
          username: true,
          password: true,
          totp: false,
        });
        expect(listed.items[0]?.uris).toEqual([{ uri: "https://github.com/login", match: "host" }]);
      }

      const revealed = await driver.reveal({ sourceId: "src_1", ref: "cipher-123" });
      expect("fields" in revealed).toBe(true);
      if ("fields" in revealed) {
        expect(revealed.fields).toEqual({
          username: "octocat",
          password: "ghp_super_secret_token",
        });
        expect(revealed.freshness).toBe("op");
      }

      driver.dispose();
    } finally {
      delete process.env.TEST_VW_CLIENT_ID;
      delete process.env.TEST_VW_CLIENT_SECRET;
      delete process.env.TEST_VW_MASTER_PW;
      void mockServer.stop(true);
    }
  });
});
