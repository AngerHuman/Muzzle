import { describe, expect, test } from "bun:test";
import { projectSecretSummary } from "../src/core/secret-crypto";
import { listSecretSummaries } from "../src/features/secrets/service";
import { useTestServer } from "./helpers";

const ctx = useTestServer();

describe("secrets.list summary cap", () => {
  test("513 rows answer 512 sorted entries with an honest total and truncation flag", () => {
    const insert = ctx.instance.db.prepare(
      `INSERT INTO secrets
        (id, key, type, plain, inject, browser, allowed_domains, allowed_bins, created_at, updated_at)
       VALUES (?, ?, 'text', 1, 0, 0, '[]', '[]', ?, ?)`,
    );
    // 0.10.9 T23: a raw write stores the payload AND its non-secret summary
    // columns together — the listing reads the summary columns without
    // decrypting `data`.
    const insertVal = ctx.instance.db.prepare(
      `INSERT INTO secret_values (secret_id, data, presence_json, uris_json, updated_at)
       VALUES (?, ?, ?, ?, ?)`,
    );
    const now = new Date().toISOString();
    ctx.instance.db.transaction(() => {
      for (let index = 0; index < 513; index += 1) {
        const suffix = String(index).padStart(4, "0");
        insert.run(`sec_cap_${suffix}`, `cap_${suffix}`, now, now);
        const payload = JSON.stringify({ type: "text", value: `value-${suffix}` });
        const projection = projectSecretSummary(payload);
        insertVal.run(
          `sec_cap_${suffix}`,
          payload,
          projection.presenceJson,
          projection.urisJson,
          now,
        );
      }
    })();

    const listing = listSecretSummaries(ctx.instance.db);

    expect(listing.secrets).toHaveLength(512);
    expect(listing.total).toBe(513);
    expect(listing.truncated).toBe(true);

    const keys = listing.secrets.map((entry) => entry.key);
    expect(keys).toEqual([...keys].sort());
    expect(keys[0]).toBe("cap_0000");
    // The page is ordered by key, so the last row of the 513 is not included.
    expect(keys.at(-1)).toBe("cap_0511");
    for (const entry of listing.secrets) {
      expect(Object.keys(entry).sort()).toEqual(["fields", "key", "modes", "type"]);
      expect(entry.type).toBe("text");
      // Non-empty `value` column, so the primary marker says present.
      expect(entry.fields).toEqual({ value: "<REDACTED>" });
      expect(JSON.stringify(entry)).not.toContain("value-");
    }
  });
});
