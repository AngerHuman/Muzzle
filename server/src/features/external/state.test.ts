import { describe, expect, test } from "bun:test";
import type { ProviderSecretMeta } from "../../core/providers/port";
import { toBindingObservation } from "./state";

function meta(overrides: Partial<ProviderSecretMeta> = {}): ProviderSecretMeta {
  return {
    externalRef: "item-1",
    type: "login",
    label: "item-1",
    fieldPresence: { username: true, password: true, totp: false },
    revision: "rev-1",
    updatedAt: "2026-11-29T00:00:00.000Z",
    deletedAt: null,
    decryptable: true,
    ...overrides,
  };
}

describe("external binding observations", () => {
  test("a readable item yields the whole observation, trash flag included", () => {
    const observation = toBindingObservation(meta({ deletedAt: "2026-11-30T18:16:42.908Z" }));
    expect(observation).toEqual({
      presence: { username: true, password: true, totp: false },
      uris: [],
      revision: "rev-1",
      updatedAt: "2026-11-29T00:00:00.000Z",
      deletedAt: "2026-11-30T18:16:42.908Z",
    });
  });

  test("an unreadable item yields nothing at all, not an empty observation", () => {
    // `deletedAt: null` from a driver that could not decrypt means "unknown";
    // an empty field map would erase the policy the operator bound.
    expect(
      toBindingObservation(meta({ decryptable: false, fieldPresence: {}, revision: undefined })),
    ).toBeNull();
  });

  test("field names the port cannot vouch for are dropped, uris are capped and matched", () => {
    const observation = toBindingObservation(
      meta({
        fieldPresence: {
          password: true,
          // Computed so it lands as an own property, like a parsed payload would.
          ["__proto__"]: true,
          "bad name": true,
          uris: true,
          totp: "yes" as never,
        },
        uris: Array.from({ length: 20 }, (_, i) => ({
          uri: `https://h${i}.example`,
          match: "host",
        })),
      }),
    );
    expect(observation?.presence).toEqual({ password: true, totp: false });
    expect(observation?.uris.length).toBe(16);
    expect(observation?.uris[0]).toEqual({ uri: "https://h0.example", match: "host" });
  });

  test("an unknown uri match falls back to default and empty uris are skipped", () => {
    const observation = toBindingObservation(
      meta({
        uris: [
          { uri: "https://a.example", match: "nonsense" },
          { uri: "", match: "host" },
        ],
      }),
    );
    expect(observation?.uris).toEqual([{ uri: "https://a.example", match: "default" }]);
  });
});
