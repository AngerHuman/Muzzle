import type { Database } from "bun:sqlite";
import { randomHex } from "../crypto";
import type { SecretModes, SecretRecord } from "../types";
import type { ValidatedSecretCreate, ValidatedSecretPatch } from "./validation";

export interface SecretRow {
  id: string;
  key: string;
  value: string;
  plain: number;
  inject: number;
  rest: number;
  allowed_domains: string;
  allowed_bins: string;
  created_at: string;
  updated_at: string;
}

const SECRET_SELECT = `
  SELECT id, key, value, plain, inject, rest, allowed_domains, allowed_bins,
         created_at, updated_at
  FROM secrets
`;

const KNOWN_PREFIXES = ["sk-proj-", "sk-", "ghp_", "xoxb-"];

export function maskSecretValue(value: string): string {
  // Very short values are masked completely: keeping a "prefix" would reveal
  // the whole secret.
  if (value.length <= 8) return "••••••••";

  const separator = value.indexOf("=");
  if (separator >= 0) return `${value.slice(0, separator + 1)}••••••••`;

  for (const prefix of KNOWN_PREFIXES) {
    if (value.startsWith(prefix)) return `${prefix}••••••••`;
  }

  if (value.startsWith("eyJ")) {
    return value.length > 10 ? `${value.slice(0, 10)}••••` : "••••••••";
  }

  return `••••••••${value.slice(-4)}`;
}

function parseList(raw: string): string[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed)
      ? parsed.filter((item): item is string => typeof item === "string")
      : [];
  } catch {
    return [];
  }
}

export function toSecretRecord(row: SecretRow): SecretRecord {
  const modes: SecretModes = {
    plain: row.plain === 1,
    inject: row.inject === 1,
    rest: row.rest === 1,
  };

  return {
    id: row.id,
    key: row.key,
    maskedValue: maskSecretValue(row.value),
    modes,
    allowedDomains: parseList(row.allowed_domains),
    allowedBins: parseList(row.allowed_bins),
    updatedAt: row.updated_at,
  };
}

export function listSecretRows(db: Database): SecretRow[] {
  return db.query(`${SECRET_SELECT} ORDER BY created_at ASC`).all() as SecretRow[];
}

export function listSecrets(db: Database): SecretRecord[] {
  return listSecretRows(db).map(toSecretRecord);
}

export function getSecretRow(db: Database, id: string): SecretRow | undefined {
  return (db.query(`${SECRET_SELECT} WHERE id = ?`).get(id) as SecretRow | null) ?? undefined;
}

export function getSecretRowByKey(db: Database, key: string): SecretRow | undefined {
  return (db.query(`${SECRET_SELECT} WHERE key = ?`).get(key) as SecretRow | null) ?? undefined;
}

export function countSecrets(db: Database): number {
  const row = db.query("SELECT COUNT(*) AS count FROM secrets").get() as { count: number } | null;
  return row?.count ?? 0;
}

export function createSecretRow(db: Database, input: ValidatedSecretCreate): SecretRow {
  const now = new Date().toISOString();
  const id = `sec_${randomHex(4)}`;

  db.query(
    `INSERT INTO secrets
      (id, key, value, plain, inject, rest, allowed_domains, allowed_bins, created_at, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  ).run(
    id,
    input.key,
    input.value,
    input.modes.plain ? 1 : 0,
    input.modes.inject ? 1 : 0,
    input.modes.rest ? 1 : 0,
    JSON.stringify(input.allowedDomains),
    JSON.stringify(input.allowedBins),
    now,
    now,
  );

  const row = getSecretRow(db, id);
  if (!row) throw new Error("Secret row disappeared after insert");
  return row;
}

export function updateSecretRow(
  db: Database,
  row: SecretRow,
  patch: ValidatedSecretPatch,
): SecretRow {
  const columns: string[] = [];
  const values: Array<string | number> = [];

  if (patch.key !== undefined) {
    columns.push("key = ?");
    values.push(patch.key);
  }
  if (patch.value !== undefined) {
    columns.push("value = ?");
    values.push(patch.value);
  }
  if (patch.modes !== undefined) {
    const modes: SecretModes = {
      plain: patch.modes.plain ?? row.plain === 1,
      inject: patch.modes.inject ?? row.inject === 1,
      rest: patch.modes.rest ?? row.rest === 1,
    };
    columns.push("plain = ?", "inject = ?", "rest = ?");
    values.push(modes.plain ? 1 : 0, modes.inject ? 1 : 0, modes.rest ? 1 : 0);
  }
  if (patch.allowedDomains !== undefined) {
    columns.push("allowed_domains = ?");
    values.push(JSON.stringify(patch.allowedDomains));
  }
  if (patch.allowedBins !== undefined) {
    columns.push("allowed_bins = ?");
    values.push(JSON.stringify(patch.allowedBins));
  }

  if (columns.length === 0) return row;

  columns.push("updated_at = ?");
  values.push(new Date().toISOString());
  values.push(row.id);
  db.query(`UPDATE secrets SET ${columns.join(", ")} WHERE id = ?`).run(...values);

  const updated = getSecretRow(db, row.id);
  if (!updated) throw new Error("Secret row disappeared after update");
  return updated;
}

export function deleteSecretRow(db: Database, id: string): void {
  db.query("DELETE FROM secrets WHERE id = ?").run(id);
}

/**
 * Imports the legacy flat `{ "key": "value" }` file only when the table is
 * empty. The file is optional and is never echoed to stdout.
 */
export async function importFlatSeedFile(db: Database, path: string): Promise<number> {
  if (countSecrets(db) > 0) return 0;

  const parsed: unknown = JSON.parse(await Bun.file(path).text());
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("Seed file must be a flat JSON object of string values.");
  }

  const entries = Object.entries(parsed as Record<string, unknown>);
  const now = new Date().toISOString();
  const insert = db.prepare(
    `INSERT INTO secrets
      (id, key, value, plain, inject, rest, allowed_domains, allowed_bins, created_at, updated_at)
     VALUES (?, ?, ?, 0, 1, 1, '[]', '[]', ?, ?)`,
  );

  db.transaction(() => {
    for (const [key, value] of entries) {
      if (typeof value !== "string" || key.trim() === "") {
        throw new Error("Seed file must be a flat JSON object of string values.");
      }
      insert.run(`sec_${randomHex(4)}`, key, value, now, now);
    }
  })();

  return entries.length;
}
