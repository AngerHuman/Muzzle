/**
 * `host.json` — the single host state file of the sudo gate.
 *
 * One file, one identity: `/var/lib/muzzle-execd/host.json` carries the host's
 * `hostId` (immutable once written) plus the two allow lists the root executor
 * enforces — `allowedUids` (who may connect to the UDS) and `allowedExclaves`
 * (whose grants this host honours).
 *
 * Both sides import this module so the writer and the reader cannot drift:
 * `clients/basic/src/sudo-gate` writes it (flock-guarded read-modify-write,
 * union on re-run) and `muzzle-execd` validates it at startup and on SIGHUP.
 * The validator is a CLOSED schema (SSOT-02): unknown top-level keys are
 * refused by both sides, so `mergeHostState` only ever merges a state that
 * carries exactly the known keys. Pure data and one runtime guard — no Node
 * or server imports — so the Hub, the console and the tests can read the
 * same shape.
 */

import { isRecord } from "./guards";

/** The only schema version `host.json` may declare. */
export const HOST_STATE_VERSION = 1;

/**
 * The `StateDirectory` name of the executor unit (systemd puts it under
 * `/var/lib`). ONE owner (SSOT-12): the unit generator, the executor's
 * compiled-in defaults and both path tables derive the state directory, the
 * host-state file and the replay-ledger path from it.
 */
export const EXECD_STATE_DIR_NAME = "muzzle-execd";

/** The executor's state directory (`StateDirectory` under `/var/lib`). */
export const DEFAULT_EXECD_STATE_DIR = `/var/lib/${EXECD_STATE_DIR_NAME}`;

/** Where systemd's `StateDirectory=muzzle-execd` puts the file. */
export const DEFAULT_HOST_STATE_PATH = `${DEFAULT_EXECD_STATE_DIR}/host.json`;

/**
 * The only top-level keys `host.json` may carry (SSOT-02). The validator
 * below rejects anything else, so the installer that writes the file and the
 * executor that reads it enforce the same closed schema — an unknown policy
 * key can never be silently accepted by one side and refused (or dropped on
 * rewrite) by the other.
 */
export const HOST_STATE_KEYS = ["v", "hostId", "allowedUids", "allowedExclaves"] as const;

/**
 * `hostId` shape: 8..128 chars of the alphabet an operator can retype from a
 * `systemctl status` line, and long enough that `host_<uuidv7>` fits.
 */
export const HOST_ID_RE = /^[A-Za-z0-9_.-]{8,128}$/;

/**
 * The single host state. `allowedUids`/`allowedExclaves` are both sorted-by-
 * insertion lists so a diff on disk stays readable; an empty list is an
 * explicit deny-all, not a corrupted file (the same rule the grant-key set
 * follows).
 */
export interface HostState {
  v: typeof HOST_STATE_VERSION;
  /** Immutable identity: every grant is bound to it, a change is a new host. */
  hostId: string;
  /** Uids the executor admits over the UDS; never 0 (root is the executor). */
  allowedUids: number[];
  /** Exclave ids whose grants this host honours; empty is deny-all. */
  allowedExclaves: string[];
}

/** Where a candidate `host.json` broke the contract, for journald/CLI output. */
export type HostStateProblem =
  | "not_an_object"
  | "unknown_key"
  | "v"
  | "hostId"
  | "allowedUids"
  | "allowedUids_entry"
  | "allowedUids_duplicate"
  | "allowedExclaves"
  | "allowedExclaves_entry"
  | "allowedExclaves_duplicate";

export type HostStateValidation =
  | { ok: true; state: HostState }
  | { ok: false; problem: HostStateProblem; message: string };

/**
 * The `host_<uuidv7>` identity generator, kept here so the writer and any
 * future reader agree on the prefix. A bare uuid stays a valid `hostId`
 * (`HOST_ID_RE` accepts it), so a hand-written file keeps loading.
 */
export function hostIdFromUuid(uuid: string): string {
  return `host_${uuid}`;
}

function fail(problem: HostStateProblem, message: string): HostStateValidation {
  return { ok: false, problem, message };
}

/**
 * Validates one candidate `host.json` value. Every violation names the field,
 * because the caller only ever turns it into a startup failure (the executor)
 * or a refusal to write (the installer): an operator must be able to fix the
 * file from the message alone.
 *
 * Unknown top-level keys are REFUSED (SSOT-02, fail-closed): a typo'd or
 * future field must not look like it took effect while the daemon runs with
 * a different contract than the operator wrote — and the installer must not
 * silently drop it on the next read-modify-write. The check runs first, so an
 * unknown key is reported before any field violation.
 *
 * Deliberately strict on `allowedUids` entries (whole numbers `>= 1`, unique):
 * uid 0 is the executor itself and can never be an admitted caller, so a `0`
 * in the list is a mistake rather than a privilege grant.
 */
export function validateHostState(value: unknown): HostStateValidation {
  if (!isRecord(value)) return fail("not_an_object", "host.json must contain a JSON object.");
  for (const key of Object.keys(value)) {
    if (!(HOST_STATE_KEYS as readonly string[]).includes(key)) {
      return fail(
        "unknown_key",
        `host.json: unknown key "${key}" (expected only ${HOST_STATE_KEYS.join(", ")}).`,
      );
    }
  }
  if (value.v !== HOST_STATE_VERSION) {
    return fail("v", `host.json: v must be ${HOST_STATE_VERSION}.`);
  }

  const hostId = value.hostId;
  if (typeof hostId !== "string" || !HOST_ID_RE.test(hostId)) {
    return fail(
      "hostId",
      'host.json: hostId must be 8..128 chars of letters, digits, ".", "_" or "-".',
    );
  }

  const rawUids = value.allowedUids;
  if (!Array.isArray(rawUids)) {
    return fail("allowedUids", "host.json: allowedUids must be an array.");
  }
  const allowedUids: number[] = [];
  const seenUids = new Set<number>();
  for (const entry of rawUids as unknown[]) {
    if (typeof entry !== "number" || !Number.isSafeInteger(entry) || entry < 1) {
      return fail(
        "allowedUids_entry",
        "host.json: allowedUids entries must be whole numbers >= 1 " +
          "(uid 0 is the executor, never a caller).",
      );
    }
    if (seenUids.has(entry)) {
      return fail("allowedUids_duplicate", `host.json: allowedUids repeats the uid ${entry}.`);
    }
    seenUids.add(entry);
    allowedUids.push(entry);
  }

  const rawExclaves = value.allowedExclaves;
  if (!Array.isArray(rawExclaves)) {
    return fail("allowedExclaves", "host.json: allowedExclaves must be an array.");
  }
  const allowedExclaves: string[] = [];
  const seenExclaves = new Set<string>();
  for (const entry of rawExclaves as unknown[]) {
    if (typeof entry !== "string" || entry.length === 0 || entry.length > 128) {
      return fail(
        "allowedExclaves_entry",
        "host.json: allowedExclaves entries must be non-empty strings of at most 128 chars.",
      );
    }
    if (seenExclaves.has(entry)) {
      return fail("allowedExclaves_duplicate", `host.json: allowedExclaves repeats "${entry}".`);
    }
    seenExclaves.add(entry);
    allowedExclaves.push(entry);
  }

  return {
    ok: true,
    state: { v: HOST_STATE_VERSION, hostId, allowedUids, allowedExclaves },
  };
}

/** Runtime guard for a `host.json` value crossing a module boundary. */
export function isHostState(value: unknown): value is HostState {
  return validateHostState(value).ok;
}

/**
 * The read-modify-write the installer performs: union one uid and one exclave
 * into an existing (or fresh) state without ever touching `hostId`. Pure so
 * the "re-run is idempotent, a second exclave only appends" contract is
 * testable without a filesystem.
 */
export function mergeHostState(
  current: HostState | null,
  update: { uid: number; exclaveId: string; newHostId: () => string },
): HostState {
  if (current === null) {
    return {
      v: HOST_STATE_VERSION,
      hostId: update.newHostId(),
      allowedUids: [update.uid],
      allowedExclaves: [update.exclaveId],
    };
  }
  return {
    v: HOST_STATE_VERSION,
    hostId: current.hostId,
    allowedUids: current.allowedUids.includes(update.uid)
      ? current.allowedUids
      : [...current.allowedUids, update.uid],
    allowedExclaves: current.allowedExclaves.includes(update.exclaveId)
      ? current.allowedExclaves
      : [...current.allowedExclaves, update.exclaveId],
  };
}
