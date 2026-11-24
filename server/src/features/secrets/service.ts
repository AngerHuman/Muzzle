import type { Database } from "bun:sqlite";
import { basename } from "node:path";
import { HttpError } from "../../core/errors";
import {
  countSecrets,
  deleteSecretRow,
  getSecretRow,
  getSecretRowByKey,
  insertSecretRow,
  insertSeedSecretRows,
  listSecretRows,
  listSecretSummaryRows,
  updateSecretRow,
} from "./repository";
import type { SecretModes, SecretRecord, SecretRow } from "./types";
import type { ValidatedSecretCreate, ValidatedSecretPatch } from "./validation";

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

type AllowedBins = { kind: "allow_all" } | { kind: "list"; bins: string[] } | { kind: "invalid" };

/**
 * Enforcement-grade parser for `allowed_bins`; fail-closed. `parseList` above
 * stays deliberately lenient because it only feeds the non-authoritative REST
 * view (`toSecretRecord`), never a release decision.
 */
function parseAllowedBins(raw: string): AllowedBins {
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed === "[]") return { kind: "allow_all" };

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { kind: "invalid" };
  }

  if (!Array.isArray(parsed)) return { kind: "invalid" };
  // Any empty array is allow-all, however it was serialised (`[]`, `[ ]`).
  if (parsed.length === 0) return { kind: "allow_all" };
  if (!parsed.every((item): item is string => typeof item === "string")) {
    return { kind: "invalid" };
  }

  return { kind: "list", bins: parsed };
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

export function listSecrets(db: Database): SecretRecord[] {
  return listSecretRows(db).map(toSecretRecord);
}

/** `secrets.list` returns at most this many entries per op frame. */
const MAX_LIST_ENTRIES = 512;

export interface SecretSummary {
  key: string;
  modes: SecretModes;
}

export interface SecretSummaryList {
  secrets: SecretSummary[];
  total: number;
  truncated: boolean;
}

/**
 * Value-free listing for Ops v1. `truncated` is honest: it reflects the real
 * row count, not whether this query happened to fill the page.
 */
export function listSecretSummaries(db: Database): SecretSummaryList {
  const rows = listSecretSummaryRows(db, MAX_LIST_ENTRIES);
  const total = countSecrets(db);

  return {
    secrets: rows.map((row) => ({
      key: row.key,
      modes: {
        plain: row.plain === 1,
        inject: row.inject === 1,
        rest: row.rest === 1,
      },
    })),
    total,
    truncated: total > MAX_LIST_ENTRIES,
  };
}

export function createSecret(db: Database, input: ValidatedSecretCreate): SecretRecord {
  if (getSecretRowByKey(db, input.key)) {
    throw new HttpError(409, `A secret with key "${input.key}" already exists.`);
  }

  try {
    return toSecretRecord(insertSecretRow(db, input));
  } catch (error) {
    if (error instanceof Error && error.message.includes("UNIQUE constraint failed")) {
      throw new HttpError(409, `A secret with key "${input.key}" already exists.`);
    }
    throw error;
  }
}

export function updateSecret(
  db: Database,
  row: SecretRow,
  patch: ValidatedSecretPatch,
): SecretRecord {
  if (patch.key !== undefined && patch.key !== row.key) {
    const existing = getSecretRowByKey(db, patch.key);
    if (existing && existing.id !== row.id) {
      throw new HttpError(409, `A secret with key "${patch.key}" already exists.`);
    }
  }

  try {
    return toSecretRecord(updateSecretRow(db, row, patch));
  } catch (error) {
    if (error instanceof Error && error.message.includes("UNIQUE constraint failed")) {
      throw new HttpError(409, `A secret with key "${patch.key ?? row.key}" already exists.`);
    }
    throw error;
  }
}

export function deleteSecret(db: Database, id: string): SecretRecord {
  const row = getSecretRow(db, id);
  if (!row) throw new HttpError(404, "Secret not found.");

  const record = toSecretRecord(row);
  deleteSecretRow(db, id);
  return record;
}

export type SecretRevealResult =
  | { value: string }
  | { error: "not_found" }
  | { error: "mode_forbidden"; mode: "plain" | "inject" }
  | { error: "bin_not_allowed"; command: string }
  | { error: "scope_corrupt" };

/**
 * The single server-side authority that releases a raw secret value: the mode
 * column and (for inject) the binary allow-list are checked here, never by the
 * agent. An empty `allowed_bins` means allow-all — the seed-import contract.
 *
 * When an allow-list exists, a `command` containing `/` is rejected instead of
 * being basename-matched: users name the binary (`sh`) and let PATH resolve it,
 * so a path can never smuggle a binary past the list.
 */
export function revealSecret(
  db: Database,
  key: string,
  mode: "plain" | "inject",
  command?: string,
): SecretRevealResult {
  const row = getSecretRowByKey(db, key);
  if (!row) return { error: "not_found" };

  if (mode === "plain" && row.plain !== 1) return { error: "mode_forbidden", mode: "plain" };
  if (mode === "plain") return { value: row.value };

  if (row.inject !== 1) return { error: "mode_forbidden", mode: "inject" };

  const allowed = parseAllowedBins(row.allowed_bins);
  if (allowed.kind === "invalid") return { error: "scope_corrupt" };

  // An empty `allowed_bins` is allow-all (the seed-import contract); a list
  // rejects any path outright and otherwise matches on the basename only.
  const commandText = command ?? "";
  if (allowed.kind !== "list") return { value: row.value };
  if (commandText.includes("/")) return { error: "bin_not_allowed", command: commandText };
  const binary = basename(commandText);
  if (!allowed.bins.includes(binary)) return { error: "bin_not_allowed", command: binary };

  return { value: row.value };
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
  for (const [key, value] of entries) {
    if (typeof value !== "string" || key.trim() === "") {
      throw new Error("Seed file must be a flat JSON object of string values.");
    }
  }

  insertSeedSecretRows(db, entries as Array<[string, string]>, new Date().toISOString());
  return entries.length;
}

export { countSecrets, getSecretRow, getSecretRowByKey };
