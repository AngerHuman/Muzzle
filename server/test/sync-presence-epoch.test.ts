import { describe, expect, test } from "bun:test";
import { openDatabase } from "../src/core/db";
import { policyEpoch } from "../src/core/policy-epoch";
import type {
  ProviderListResult,
  ProviderSecretMeta,
  SecretProvider,
} from "../src/core/providers/port";
import { createProviderRegistry } from "../src/core/providers/registry";
import { syncSourcePresence } from "../src/features/external";
import { createSourceDirectory } from "../src/features/sources";
import { insertSourceRow } from "../src/features/sources/repository";
import { validateSourceCreate } from "../src/features/sources/validation";

/**
 * T16: syncSourcePresence is a policy mutation path — a pass that actually
 * changed bindings bumps the policy epoch (so in-flight reveals/fills/claims
 * re-validate fail-closed) and notifies the browser-policy hook the
 * composition root injects. A pass that changed nothing moves neither.
 *
 * Lives in server/test because it inserts source rows through the sources
 * feature, which no other feature may import.
 */

const ITEM: ProviderSecretMeta = {
  externalRef: "item-1",
  type: "login",
  label: "GitHub Prod",
  fieldPresence: { username: true, password: true },
  revision: "rev-1",
  updatedAt: "2026-11-29T00:00:00.000Z",
  deletedAt: null,
  decryptable: true,
};

function makeProvider(list: () => Promise<ProviderListResult>): SecretProvider {
  return {
    probe: async () => ({ ok: true }),
    list,
    reveal: async () => ({ fields: { password: "x" }, freshness: "op" }),
  };
}

function insertSource(db: ReturnType<typeof openDatabase>, name: string) {
  return insertSourceRow(
    db,
    validateSourceCreate({
      name,
      kind: "vaultwarden",
      baseUrl: "https://vault.example.com",
      config: { email: "ops@example.com", masterPassword: "test-master-password" },
    }),
  );
}

describe("syncSourcePresence policy-epoch wiring (T16)", () => {
  test("a pass that changed bindings bumps the epoch and notifies the hook", async () => {
    const db = openDatabase(":memory:");
    try {
      const source = insertSource(db, "vw-epoch-a");
      const registry = createProviderRegistry(() => ({
        provider: makeProvider(async () => ({ items: [ITEM] })),
        maxConcurrent: 2,
      }));
      const before = policyEpoch.snapshot();
      const notifications: Array<{ scope: unknown; reason: string }> = [];

      const report = await syncSourcePresence(
        db,
        createSourceDirectory(db),
        source.id,
        registry,
        (scope, reason) => {
          notifications.push({ scope, reason });
        },
      );
      expect(report.created).toBe(1);

      const after = policyEpoch.snapshot();
      expect(after.global).toBe(before.global + 1);
      expect(after.source).toBe(before.source + 1);
      expect(after.secret).toBe(before.secret);
      expect(after.exclave).toBe(before.exclave);
      expect(notifications).toEqual([
        { scope: { sourceId: source.id }, reason: "source presence synced" },
      ]);
    } finally {
      db.close();
    }
  });

  test("a no-change pass moves neither the epoch nor the hook", async () => {
    const db = openDatabase(":memory:");
    try {
      const source = insertSource(db, "vw-epoch-b");
      const registry = createProviderRegistry(() => ({
        provider: makeProvider(async () => ({ items: [ITEM] })),
        maxConcurrent: 2,
      }));
      const notifications: Array<{ scope: unknown; reason: string }> = [];
      const hook = (scope: unknown, reason: string) => {
        notifications.push({ scope, reason });
      };

      // The first pass imports the item (a mutation)…
      await syncSourcePresence(db, createSourceDirectory(db), source.id, registry, hook);
      expect(notifications).toHaveLength(1);
      const before = policyEpoch.snapshot();

      // …the second pass over the identical listing changes nothing.
      const report = await syncSourcePresence(
        db,
        createSourceDirectory(db),
        source.id,
        registry,
        hook,
      );
      expect(report.applied).toBe(0);
      expect(report.missing).toHaveLength(0);
      expect(policyEpoch.snapshot()).toEqual(before);
      expect(notifications).toHaveLength(1);
    } finally {
      db.close();
    }
  });

  test("a failed listing moves neither the epoch nor the hook", async () => {
    const db = openDatabase(":memory:");
    try {
      const source = insertSource(db, "vw-epoch-c");
      const registry = createProviderRegistry(() => ({
        provider: makeProvider(async () => ({ error: "upstream_unavailable", detail: "down" })),
        maxConcurrent: 2,
      }));
      const before = policyEpoch.snapshot();
      const notifications: unknown[] = [];

      await expect(
        syncSourcePresence(db, createSourceDirectory(db), source.id, registry, (scope, reason) => {
          notifications.push({ scope, reason });
        }),
      ).rejects.toThrow();
      expect(policyEpoch.snapshot()).toEqual(before);
      expect(notifications).toHaveLength(0);
    } finally {
      db.close();
    }
  });
});
