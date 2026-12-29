import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as path from "node:path";
import {
  BROWSER_LOCALE_MESSAGE,
  BROWSER_TIMEZONE_MESSAGE,
  isValidIanaTimezone,
  LOCALE_BCP47_RE,
  MAX_LOCALE_LENGTH,
  MAX_TIMEZONE_LENGTH,
} from "@muzzle/protocol/browser-dto";
import { ID_SEGMENT_RE, ID_SEGMENT_SOURCE } from "@muzzle/protocol/wire-shapes";
import {
  Custom,
  IsIn,
  IsInt,
  IsOptional,
  IsString,
  isAbsolutePath,
  Matches,
  MaxLength,
  Validator,
} from "@muzzle/validator";

/**
 * Navigator ProfileStore: the navigator-side persistent profile store for
 * "persistent browser sessions Phase 1".
 *
 * The store lives inside the navigator supervisor process (uid 1000, ambient
 * CAP_DAC_OVERRIDE in the production compose) on a dedicated persistent Docker
 * volume mounted at rootDir (e.g. /var/lib/navigator/profiles). It owns the
 * lifecycle of per-profile Firefox user-data dirs:
 *
 *   <rootDir>/<profileId>/            saved profile dir, mode 0700
 *   <rootDir>/<profileId>/profile/    the Firefox user-data dir
 *   <rootDir>/<profileId>/meta.json   { schemaVersion, browserVersion, fingerprint,
 *                                       locale?, timezone? (0.9.18 additive) }
 *   <rootDir>/.staging/               mode 0711 (traverse-only for non-owners)
 *   <rootDir>/.staging/<sessionId>/   active session's user-data dir
 *
 * Flow: prepare() hands the launcher a staging dir (fresh, or a copy of the
 * saved profile); the browser runs against it as user_data_dir; commit()
 * atomically swaps the staging tree in as the new saved profile; discardStaging()
 * / wipeStaging() drop trees that must not survive.
 *
 * Fail-closed properties (the volume is writable by a potentially compromised
 * browser uid inside the session user-data dirs, so every read of persisted
 * state is defended):
 * - profileId/sessionId are re-validated against PROFILE_ID_RE on every public
 *   method (defense in depth — the control API DTO validates shapes earlier);
 * - a saved profile dir that is a symlink, or whose tree contains ANY unsafe
 *   entry (symlink, special file like FIFO/socket/device, or a hardlinked
 *   regular file), is refused with "profile_unrestorable" — a planted entry
 *   must never be followed or persisted by a later copy (round-5 finding 1);
 * - meta.json is opened ONCE with O_RDONLY|O_NOFOLLOW and read through the
 *   open descriptor after fstat (the captureRecording pattern in sessions.ts):
 *   the checked inode is the read inode, no stat-then-read TOCTOU;
 * - a staging tree containing an unsafe entry (symlink, special file,
 *   hardlink) at commit time is wiped, never saved (round-5 finding 1);
 * - the profile swap is rename-based on one filesystem (atomic), with
 *   best-effort rollback on mid-swap failure;
 * - logs carry metadata only (ids, events, statuses) — never file contents.
 *
 * Structured input validation goes through @muzzle/validator DTO classes
 * (AGENTS.md) — no handwritten typeof/regex/length checks on input shapes.
 */

/**
 * Profile id shape; also the session id shape. MUST start with an
 * alphanumeric: a leading dot would make ".", "..", ".staging" or the
 * commit temp dirs (".new-*"/".old-*") valid ids, and path.join(root, "..")
 * would escape the store root on rmSync (arbitrary directory deletion).
 * This is the shared @muzzle/protocol/wire-shapes ID_SEGMENT_RE — dto.ts
 * (SESSION_ID_RE/PROFILE_ID_RE), the Hub ops DTOs, the exclave client and
 * BROWSER_PROFILE_NAME_RE in @muzzle/protocol all import the same constant.
 */
export const PROFILE_ID_RE = ID_SEGMENT_RE;
/** Version of the persisted meta.json shape; bumped on any format change. */
export const PROFILE_SCHEMA_VERSION = 1;

export type ProfileStoreErrorCode = "profile_unrestorable" | "profile_io";

export class ProfileStoreError extends Error {
  constructor(
    message: string,
    readonly code: ProfileStoreErrorCode,
    /** Relative path of the offending entry (symlink rejections) — metadata only. */
    readonly entry?: string,
    /**
     * Fixed machine-readable reason code carried into the
     * profile.prepare_rejected structured log (metadata only — never values).
     */
    readonly reason?: string,
  ) {
    super(message);
    this.name = "ProfileStoreError";
  }
}

export interface PreparedProfile {
  /** Absolute path <rootDir>/.staging/<sessionId> — becomes the browser user_data_dir. */
  stagingDir: string;
  /**
   * The full fpgen fingerprint object to pass to the launcher as its
   * `fingerprint` option (camoucore merges it via fromFpgen; a partial object
   * like { seed } is NOT valid there). Generated once at profile creation and
   * persisted in meta.json, so every restore presents the same identity.
   */
  fingerprint: Record<string, unknown>;
  status: "created" | "restored";
  /**
   * 0.9.18 egress identity: the profile's FROZEN locale/timezone from
   * meta.json. Present on "restored" when the profile was created/committed
   * with resolved values; absent on "created" (nothing stored yet) and on
   * profiles saved before 0.9.18 or during an exclave fallback (they adopt
   * the live values on the next open and freeze them at that commit). On
   * restore these values win over the incoming per-open ones.
   */
  locale?: string;
  timezone?: string;
}

/**
 * The default fingerprint generator: camoucore's own generateFingerprint
 * (the same function the launcher calls when no fingerprint is passed, so a
 * profile's identity is drawn from exactly the distribution ephemeral
 * sessions get). camoucore is camoucat's pinned dependency and the camoucat
 * wrapper root does not re-export generateFingerprint, so it is resolved
 * through camoucat's own module path: createRequire(import.meta.resolve(
 * "camoucat")) walks the standard Node resolution chain from inside the
 * camoucat package to its sibling camoucore package — this works both with
 * bun's isolated linker (sibling inside the .bun store) and with hoisted
 * layouts, and declares NO new dependency (no package.json/lockfile change).
 * Loaded lazily on first use: importing "camoucat" (sessions.ts does this at
 * module load, before any open) is what points fpgen at the configured model
 * dir (CAMOUCAT_FPGEN_DATA) via camoucore's launcher paths module, and unit
 * tests inject a fake generator instead of loading the real one.
 */
let defaultGenerator: (() => Record<string, unknown>) | null = null;

function loadDefaultFingerprintGenerator(): () => Record<string, unknown> {
  if (defaultGenerator === null) {
    const require = createRequire(import.meta.resolve("camoucat"));
    const mod = require("camoucore/camoucat/fingerprints.js") as {
      generateFingerprint: (conditions?: Record<string, unknown>) => Record<string, unknown>;
    };
    if (typeof mod.generateFingerprint !== "function") {
      throw new Error("camoucore generateFingerprint is not available");
    }
    // No conditions: mirrors the launcher's own default draw in this
    // deployment (camoucore explicitly supports cross-OS identities on a
    // Linux host — it adapts prefs for the claimed OS).
    defaultGenerator = () => mod.generateFingerprint({});
  }
  return defaultGenerator;
}

/**
 * Defense-in-depth id shape check (AGENTS.md: structured input validation is a
 * @muzzle/validator DTO, never a handwritten regex check). Decorator order is
 * TC39 bottom-up: the constraint (@Matches) sits ABOVE the base (@IsString).
 */
class ProfileIdDto extends Validator {
  @Matches(PROFILE_ID_RE)
  @IsString()
  profileId: string;
}

class SessionIdDto extends Validator {
  @Matches(PROFILE_ID_RE)
  @IsString()
  sessionId: string;
}

/**
 * Shape of the persisted <profileId>/meta.json. Unknown keys are stripped
 * (default options), so a future schemaVersion can add fields without breaking
 * older readers — the schemaVersion gate below is what refuses unknown formats.
 */
class ProfileMetaDto extends Validator {
  @IsIn([PROFILE_SCHEMA_VERSION])
  @IsInt()
  schemaVersion: number;

  @IsString()
  browserVersion: string;

  /**
   * Round-5 finding 5: the fingerprint must be a NON-EMPTY object — an empty
   * {} fingerprint is a corrupt saved profile (camoucore's fromFpgen would
   * misapply it), refused as profile_unrestorable instead of restored.
   */
  @Custom((value: unknown) => {
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      return "fingerprint must be an object";
    }
    if (Object.keys(value).length === 0) {
      return "fingerprint must not be empty";
    }
    return true;
  })
  fingerprint: Record<string, unknown>;

  /**
   * 0.9.18 egress identity: the profile's FROZEN resolved locale/timezone,
   * written additively at commit (no schemaVersion bump — unknown keys are
   * stripped by older readers, and old meta.json without these fields still
   * restores and adopts live values on its next open). Validated with the
   * shared @muzzle/protocol helpers; a malformed stored value fails the
   * restore closed (profile_unrestorable).
   */
  @Matches(LOCALE_BCP47_RE, BROWSER_LOCALE_MESSAGE)
  @MaxLength(MAX_LOCALE_LENGTH, BROWSER_LOCALE_MESSAGE)
  @IsString(BROWSER_LOCALE_MESSAGE)
  @IsOptional()
  locale?: string;

  @Custom(isValidIanaTimezone, BROWSER_TIMEZONE_MESSAGE)
  @MaxLength(MAX_TIMEZONE_LENGTH, BROWSER_TIMEZONE_MESSAGE)
  @IsString(BROWSER_TIMEZONE_MESSAGE)
  @IsOptional()
  timezone?: string;
}

function assertProfileId(profileId: string): void {
  const parsed = ProfileIdDto.validate({ profileId });
  if (!parsed.ok) {
    throw new ProfileStoreError("invalid profile id", "profile_io");
  }
}

function assertSessionId(sessionId: string): void {
  const parsed = SessionIdDto.validate({ sessionId });
  if (!parsed.ok) {
    throw new ProfileStoreError("invalid session id", "profile_io");
  }
}

/**
 * lstat that returns null when the path is absent (ENOENT / ENOTDIR) and
 * rethrows anything else — callers map unexpected IO errors to their own
 * ProfileStoreError. lstat never follows symlinks: a link is seen as a link.
 */
function lstatOrNull(target: string): fs.Stats | null {
  try {
    return fs.lstatSync(target);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return null;
    throw err;
  }
}

/** Hard cap on meta.json reads — a saved profile meta is tiny; bigger means corrupt. */
const MAX_META_BYTES = 1024 * 1024;

/**
 * Transient Firefox caches/locks stripped from the top level of a staging tree
 * at commit time — they must never persist into a saved profile (stale locks
 * would break the next launch; caches are rebuildable and bloat the volume).
 * Stripped BEFORE the commit symlink walk: several of these (Firefox's
 * .parentlock on Linux) are symlinks by design, and rmSync never follows
 * symlinks, so stripping a planted link is safe.
 */
const TRANSIENT_ENTRY_NAMES = [
  "cache2",
  "startupCache",
  "thumbnails",
  "safebrowsing",
  "shader-cache",
  ".parentlock",
  "parent.lock",
  "lock",
  ".lock",
] as const;

/**
 * Commit temp-entry shape: `.new-<profileId>-<hex>` / `.old-<profileId>-<hex>`
 * (commit() builds them with randomBytes(4).toString("hex") — 8 hex chars).
 * Name matching here CLASSIFIES filesystem entries (domain logic), it is not
 * input validation — the extracted profileId is additionally checked against
 * PROFILE_ID_RE before any path is built from it (defense in depth, same as
 * every public method).
 */
const COMMIT_TEMP_RE = new RegExp(`^\\.(new|old)-(${ID_SEGMENT_SOURCE})-([0-9a-f]{8})$`);

export class ProfileStore {
  /** The configured browser version, echoed back for callers writing meta.json. */
  readonly browserVersion: string;

  private readonly rootDir: string;
  private readonly stagingRoot: string;
  private readonly log: (fields: Record<string, unknown>) => void;
  /** Fingerprint generator for new profiles (injectable test seam). Null
   *  means "load the camoucore default lazily on first use". */
  private readonly generateFingerprintOpt: (() => Record<string, unknown>) | null;
  /**
   * Round-4 finding 3: profile ids the Hub has REVOKED (secret/source/
   * exclave cascade or explicit browser_profile_delete). The tombstone is
   * recorded BEFORE the saved bytes are deleted (revokeProfile), so an
   * in-flight close commit is refused in ANY interleaving: commit-then-
   * delete lets the delete remove the committed bytes; delete-then-commit
   * is refused here. prepare() and commit() both refuse a revoked id, so a
   * late open cannot launch deleted bytes and a late close cannot
   * resurrect them. Bounded: the Hub mints a fresh opaque id for every new
   * profile (ids are never reused), so evicting the OLDEST tombstones
   * cannot re-open a race for a live id — only recent in-flight opens and
   * closes reference recent ids.
   */
  private readonly revokedProfileIds = new Set<string>();
  /** Bound on the revocation tombstone set (see revokedProfileIds). */
  private static readonly MAX_REVOKED_PROFILE_IDS = 1024;

  constructor(opts: {
    rootDir: string;
    browserVersion: string;
    log?: (fields: Record<string, unknown>) => void;
    /** Test seam: replace the camoucore fpgen draw with a fake. */
    generateFingerprint?: () => Record<string, unknown>;
  }) {
    // Plain Error (not ProfileStoreError) for a misconfigured root: this is a
    // programming/deployment error, not a runtime profile failure. isAbsolutePath
    // (from @muzzle/validator) requires an absolute, ".."-free path.
    if (!isAbsolutePath(opts.rootDir)) {
      throw new Error(
        `ProfileStore rootDir must be an absolute path, got: ${String(opts.rootDir)}`,
      );
    }
    this.rootDir = opts.rootDir;
    this.browserVersion = opts.browserVersion;
    this.log = opts.log ?? (() => {});
    this.generateFingerprintOpt = opts.generateFingerprint ?? null;
    this.stagingRoot = path.join(this.rootDir, ".staging");
    fs.mkdirSync(this.rootDir, { recursive: true });
    fs.mkdirSync(this.stagingRoot, { recursive: true });
    // Traverse-only for non-owners (0711): the browser uid (1001) may pass
    // through to its own staging dir by exact path but can neither list
    // saved profiles nor sibling staging dirs. Enforced HERE, by the
    // supervisor as the directory owner (the entrypoint chowns the volume to
    // this uid at container start), so the mode is self-healing on every
    // start regardless of what state the volume was left in. A chmod failure
    // (the volume is not owned by this uid — the entrypoint prep did not
    // run) throws and the caller fails closed to profile_storage_disabled.
    fs.chmodSync(this.rootDir, 0o711);
    fs.chmodSync(this.stagingRoot, 0o711);
  }

  /**
   * R09 diagnostics: emit the metadata-only profile.prepare_rejected structured
   * log for a silent profile_unrestorable refusal branch. The reason is a fixed
   * machine-readable code; field is an optional DTO field path (never values).
   * Branches that already log their own explicit event (unsafe_entry_rejected,
   * empty_data_dir_rejected, revoked_refused) do NOT call this — no double-log.
   */
  private logPrepareRejected(
    profileId: string,
    sessionId: string,
    reason: string,
    field?: string,
  ): void {
    this.log({
      event: "profile.prepare_rejected",
      profileId,
      sessionId,
      reason,
      ...(field !== undefined ? { field } : {}),
    });
  }

  /**
   * Prepare the user-data dir for one session of one profile.
   *
   * - No saved profile: fresh staging dir + a freshly drawn fpgen fingerprint
   *   (the full object the launcher expects), status "created".
   * - Saved profile present: the meta.json is read through an O_NOFOLLOW open
   *   (symlinked meta refused), shape- and browser-version-checked, the saved
   *   tree is walked with lstat (ANY symlink refuses the restore), then copied
   *   into a fresh staging dir; status "restored" with the saved fingerprint.
   *
   * A stale staging dir from a crashed session is removed first — it must
   * never be reused.
   */
  prepare(profileId: string, sessionId: string): PreparedProfile {
    assertProfileId(profileId);
    assertSessionId(sessionId);
    // Round-4 finding 3: a revoked profile id is never launched — an open
    // that was in flight when the Hub revoked the profile (cascade/explicit
    // delete) must not restore deleted bytes or fresh-create under a revoked
    // id (a later commit would resurrect them). The Hub mints a fresh opaque
    // id for every new profile, so refusing here never breaks the normal
    // delete-then-new-profile flow.
    if (this.revokedProfileIds.has(profileId)) {
      this.log({ event: "profile.revoked_refused", profileId, sessionId, op: "prepare" });
      throw new ProfileStoreError("profile was revoked", "profile_unrestorable");
    }
    const stagingDir = path.join(this.stagingRoot, sessionId);
    // Stale staging dir from a crashed session must never be reused. rmSync
    // lstats the path: a symlinked entry is unlinked itself, never followed.
    fs.rmSync(stagingDir, { recursive: true, force: true });

    const profileDir = path.join(this.rootDir, profileId);
    let profileStat: fs.Stats | null;
    try {
      profileStat = lstatOrNull(profileDir);
    } catch {
      this.logPrepareRejected(profileId, sessionId, "profile_dir_unreadable");
      throw new ProfileStoreError(
        "profile dir unreadable",
        "profile_unrestorable",
        undefined,
        "profile_dir_unreadable",
      );
    }

    if (profileStat === null) {
      // No saved profile yet: fresh staging dir + a freshly drawn full fpgen
      // fingerprint (persisted at commit, reused on every restore). A
      // generator failure (e.g. the fpgen model dir is not mounted) fails the
      // open closed — never fall back to a partial/placeholder fingerprint,
      // which camoucore would feed to fromFpgen and misapply.
      fs.mkdirSync(stagingDir, { recursive: true });
      let fingerprint: Record<string, unknown>;
      try {
        const gen = this.generateFingerprintOpt ?? loadDefaultFingerprintGenerator();
        fingerprint = gen();
      } catch (err) {
        try {
          fs.rmSync(stagingDir, { recursive: true, force: true });
        } catch {
          // best-effort
        }
        this.log({
          event: "profile.fingerprint_generation_failed",
          profileId,
          sessionId,
          reason: err instanceof Error ? err.message : String(err),
        });
        throw new ProfileStoreError("fingerprint generation failed", "profile_io");
      }
      this.log({ event: "profile.prepared", profileId, sessionId, status: "created" });
      return { stagingDir, fingerprint, status: "created" };
    }

    if (profileStat.isSymbolicLink() || !profileStat.isDirectory()) {
      // A symlinked (or non-directory) profile dir is refused outright: the
      // saved tree must be a real directory, never a link a copy would follow.
      this.log({
        event: "profile.unsafe_entry_rejected",
        profileId,
        sessionId,
        location: "profileDir",
      });
      throw new ProfileStoreError("profile dir is not a real directory", "profile_unrestorable");
    }

    const meta = this.readMeta(profileDir, profileId, sessionId);

    // Browser version gate: a profile saved by a different browser build is not
    // restorable into this one (user-data format drift). An empty configured
    // browserVersion skips the check (local dev).
    if (this.browserVersion !== "" && meta.browserVersion !== this.browserVersion) {
      this.logPrepareRejected(profileId, sessionId, "browser_version_mismatch");
      throw new ProfileStoreError(
        "profile browser version mismatch",
        "profile_unrestorable",
        undefined,
        "browser_version_mismatch",
      );
    }

    const userDataDir = path.join(profileDir, "profile");
    let dataStat: fs.Stats | null;
    try {
      dataStat = lstatOrNull(userDataDir);
    } catch {
      this.logPrepareRejected(profileId, sessionId, "data_dir_unreadable");
      throw new ProfileStoreError(
        "profile data dir unreadable",
        "profile_unrestorable",
        undefined,
        "data_dir_unreadable",
      );
    }
    if (dataStat === null) {
      // meta.json without its user-data dir is a corrupt saved profile.
      this.logPrepareRejected(profileId, sessionId, "data_dir_missing");
      throw new ProfileStoreError(
        "profile data dir missing",
        "profile_unrestorable",
        undefined,
        "data_dir_missing",
      );
    }
    if (dataStat.isSymbolicLink() || !dataStat.isDirectory()) {
      // A symlinked (or non-directory) user-data dir is refused outright.
      this.log({
        event: "profile.unsafe_entry_rejected",
        profileId,
        sessionId,
        location: "userDataDir",
      });
      throw new ProfileStoreError(
        "profile data dir is not a real directory",
        "profile_unrestorable",
      );
    }
    // Round-5 finding 5: an EMPTY profile/ user-data dir is a corrupt saved
    // profile — a real Firefox profile always has content. Refuse to restore
    // instead of silently launching a fresh browser under a saved identity.
    let dataEntries: string[];
    try {
      dataEntries = fs.readdirSync(userDataDir);
    } catch {
      this.logPrepareRejected(profileId, sessionId, "data_dir_unreadable");
      throw new ProfileStoreError(
        "profile data dir unreadable",
        "profile_unrestorable",
        undefined,
        "data_dir_unreadable",
      );
    }
    if (dataEntries.length === 0) {
      this.log({ event: "profile.empty_data_dir_rejected", profileId, sessionId });
      throw new ProfileStoreError("profile data dir is empty", "profile_unrestorable");
    }

    // Tree-safety protection (round-5 finding 1): walk the saved tree with
    // lstat; ANY symlink, special file (FIFO/socket/device) or hardlinked
    // regular file anywhere means a compromised browser uid planted an entry
    // a later copy would follow or persist — refuse to restore.
    try {
      this.assertTreeEntriesSafe(userDataDir, "profile contains an unsafe entry");
    } catch (err) {
      if (err instanceof ProfileStoreError) {
        this.log({
          event: "profile.unsafe_entry_rejected",
          profileId,
          sessionId,
          location: "profile",
          ...(err.entry !== undefined ? { entry: err.entry } : {}),
        });
        throw err;
      }
      this.logPrepareRejected(profileId, sessionId, "data_dir_unreadable");
      throw new ProfileStoreError(
        "profile data dir unreadable",
        "profile_unrestorable",
        undefined,
        "data_dir_unreadable",
      );
    }

    fs.mkdirSync(stagingDir, { recursive: true });
    try {
      // cpSync merges the source CONTENTS into the existing staging dir, so
      // stagingDir itself becomes the browser user_data_dir (mirroring the
      // saved <profileId>/profile/ layout).
      fs.cpSync(userDataDir, stagingDir, { recursive: true });
    } catch {
      // Best-effort cleanup of the half-copied staging tree.
      try {
        fs.rmSync(stagingDir, { recursive: true, force: true });
      } catch {
        // best-effort
      }
      throw new ProfileStoreError("profile copy failed", "profile_io");
    }
    this.log({ event: "profile.prepared", profileId, sessionId, status: "restored" });
    return {
      stagingDir,
      fingerprint: meta.fingerprint,
      status: "restored",
      // 0.9.18: the frozen egress identity rides back to the session so a
      // restore prefers it over the incoming per-open values.
      ...(meta.locale !== undefined ? { locale: meta.locale } : {}),
      ...(meta.timezone !== undefined ? { timezone: meta.timezone } : {}),
    };
  }

  /**
   * Save the session's staging tree as the new saved profile (atomic swap).
   *
   * The staging tree is walked for symlinks first — a tainted tree is wiped
   * and never saved. Transient caches/locks are stripped, then the tree is
   * renamed into a temp dir next to .staging, meta.json is written, and the
   * temp dir is renamed over <rootDir>/<profileId> (same filesystem, so each
   * rename is atomic). A mid-swap failure rolls back best-effort: the previous
   * saved profile is put back and the session's tree is returned to its
   * staging dir.
   */
  commit(
    profileId: string,
    sessionId: string,
    meta: {
      browserVersion: string;
      fingerprint: Record<string, unknown>;
      /**
       * 0.9.18 egress identity: the session's EFFECTIVE resolved
       * locale/timezone, frozen additively into meta.json. Absent (a
       * fallback open carried none) writes nothing — the profile is not
       * poisoned with the en-US/UTC defaults and adopts live values on its
       * next restore.
       */
      locale?: string;
      timezone?: string;
    },
  ): void {
    assertProfileId(profileId);
    assertSessionId(sessionId);
    // Round-4 finding 3 (defense in depth behind teardownSession's own
    // check): a revoked profile is never committed — the staging dir is
    // discarded by the caller and the close answers profileSaved:false, so
    // deleted bytes are never resurrected in any interleaving.
    if (this.revokedProfileIds.has(profileId)) {
      this.log({ event: "profile.revoked_refused", profileId, sessionId, op: "commit" });
      throw new ProfileStoreError("profile was revoked", "profile_unrestorable");
    }
    const stagingDir = path.join(this.stagingRoot, sessionId);
    let stagingStat: fs.Stats | null;
    try {
      stagingStat = lstatOrNull(stagingDir);
    } catch {
      throw new ProfileStoreError("staging dir unreadable", "profile_io");
    }
    if (stagingStat === null) {
      throw new ProfileStoreError("staging dir missing", "profile_io");
    }

    // Strip transient caches/locks FIRST — they are deleted unconditionally
    // and never persist into a saved profile, and some of them are symlinks
    // BY DESIGN (Firefox creates .parentlock as a symlink on Linux), so
    // walking before stripping would refuse every real Firefox profile at
    // commit. rmSync never follows symlinks (a planted link is unlinked
    // itself), so stripping is safe; the walk below then covers exactly the
    // tree that gets persisted.
    for (const name of TRANSIENT_ENTRY_NAMES) {
      fs.rmSync(path.join(stagingDir, name), { recursive: true, force: true });
    }

    // Tree-safety walk over what remains (round-5 finding 1): a tainted
    // staging tree (symlink, special file, hardlink) is never saved — wipe
    // it (fail closed) and refuse.
    try {
      this.assertTreeEntriesSafe(stagingDir, "staging contains an unsafe entry");
    } catch (err) {
      if (err instanceof ProfileStoreError) {
        try {
          fs.rmSync(stagingDir, { recursive: true, force: true });
        } catch {
          // best-effort; the tree is refused regardless
        }
        this.log({
          event: "profile.unsafe_entry_rejected",
          profileId,
          sessionId,
          location: "staging",
          ...(err.entry !== undefined ? { entry: err.entry } : {}),
        });
        throw err;
      }
      throw new ProfileStoreError("staging dir unreadable", "profile_io");
    }

    // R09 fix: validate the meta.json payload against ProfileMetaDto BEFORE
    // any atomic swap/promotion. An invalid meta must fail at SAVE time
    // (the close answers profileSaved:false) rather than producing an
    // unrestorable profile on reopen. The payload is built exactly as it
    // will be written to disk, then validated through the same DTO the
    // restore path uses — a profile that would fail prepare() can never be
    // committed. Fail-closed: the staging dir is left for the caller to
    // discard; no temp dirs are created yet.
    const metaPayload = {
      schemaVersion: PROFILE_SCHEMA_VERSION,
      browserVersion: meta.browserVersion,
      fingerprint: meta.fingerprint,
      // 0.9.18: additive frozen egress identity (absent -> not written).
      ...(meta.locale !== undefined ? { locale: meta.locale } : {}),
      ...(meta.timezone !== undefined ? { timezone: meta.timezone } : {}),
    };
    const metaCheck = ProfileMetaDto.validate(metaPayload);
    if (!metaCheck.ok) {
      const field = metaCheck.issues[0]?.path;
      this.log({
        event: "profile.commit_rejected",
        profileId,
        sessionId,
        reason: "meta_invalid_shape",
        ...(field !== undefined ? { field } : {}),
      });
      throw new ProfileStoreError(
        "profile meta invalid at commit",
        "profile_unrestorable",
        undefined,
        "meta_invalid_shape",
      );
    }

    const profileDir = path.join(this.rootDir, profileId);
    const newDir = path.join(
      this.stagingRoot,
      `.new-${profileId}-${randomBytes(4).toString("hex")}`,
    );
    let oldDir: string | null = null;
    try {
      fs.mkdirSync(newDir, { recursive: true });
      // The staging dir becomes <profileId>/profile via rename (same fs).
      fs.renameSync(stagingDir, path.join(newDir, "profile"));
      fs.writeFileSync(path.join(newDir, "meta.json"), JSON.stringify(metaPayload, null, 2));
      fs.chmodSync(newDir, 0o700);

      // Atomic swap: move the old saved profile aside, rename the new one into
      // place, then drop the old one. Both renames stay on the same filesystem
      // (.staging lives under rootDir), so each is atomic.
      if (lstatOrNull(profileDir) !== null) {
        oldDir = path.join(this.stagingRoot, `.old-${profileId}-${randomBytes(4).toString("hex")}`);
        fs.renameSync(profileDir, oldDir);
      }
      fs.renameSync(newDir, profileDir);
    } catch {
      // Best-effort rollback: put the previous saved profile back, return the
      // session's tree to its staging dir, and remove the temp dirs.
      try {
        if (oldDir !== null) fs.renameSync(oldDir, profileDir);
      } catch {
        // best-effort
      }
      try {
        fs.renameSync(path.join(newDir, "profile"), stagingDir);
      } catch {
        // best-effort
      }
      try {
        fs.rmSync(newDir, { recursive: true, force: true });
      } catch {
        // best-effort
      }
      try {
        if (oldDir !== null) fs.rmSync(oldDir, { recursive: true, force: true });
      } catch {
        // best-effort
      }
      throw new ProfileStoreError("profile commit failed", "profile_io");
    }
    if (oldDir !== null) {
      try {
        fs.rmSync(oldDir, { recursive: true, force: true });
      } catch {
        // best-effort; a leftover .old- dir is wiped by wipeStaging/gc
      }
    }
    this.log({ event: "profile.committed", profileId, sessionId });
  }

  /**
   * Best-effort removal of one session's staging dir (session close without
   * commit). Never throws on IO failure — only an invalid id shape throws.
   */
  discardStaging(sessionId: string): void {
    assertSessionId(sessionId);
    try {
      fs.rmSync(path.join(this.stagingRoot, sessionId), { recursive: true, force: true });
    } catch {
      this.log({ event: "profile.staging_discard_failed", sessionId });
    }
  }

  /**
   * Best-effort removal of entries inside <rootDir>/.staging (the dir itself
   * is kept). Used at navigator startup (crash leftovers) and by gc. Entries
   * whose name is in exceptSessionIds are SKIPPED — those are live (or
   * in-flight) sessions whose user-data dir must not be deleted out from
   * under them. Never throws on IO failure.
   *
   * Round-4 finding 2: commit temp entries (.new-* / .old-*) are recovered
   * BEFORE anything is wiped — a crash between the commit renames leaves the
   * ONLY saved bytes in those temp dirs, which a plain wipe would delete
   * (silent data loss: the next prepare would fresh-create the profile).
   */
  wipeStaging(exceptSessionIds: readonly string[] = []): void {
    const skip = new Set(exceptSessionIds);
    let names: string[];
    try {
      names = fs.readdirSync(this.stagingRoot);
    } catch {
      return;
    }
    // Crash recovery for interrupted commits runs first; it answers the
    // entry names that must NOT be wiped (failed recoveries keep the only
    // saved bytes rather than deleting them).
    const keep = this.recoverInterruptedCommits(names);
    for (const name of names) {
      if (skip.has(name) || keep.has(name)) continue;
      try {
        fs.rmSync(path.join(this.stagingRoot, name), { recursive: true, force: true });
      } catch {
        this.log({ event: "profile.staging_wipe_failed", entry: name });
      }
    }
  }

  /**
   * Round-4 finding 2: crash recovery for interrupted commits, run at the
   * top of wipeStaging (navigator startup and gc both wipe staging, so both
   * recover). commit() swaps the saved profile with two renames — the old
   * profile aside to `.old-<id>-<hex>`, the new one into place from
   * `.new-<id>-<hex>`; a crash between them leaves NO <rootDir>/<profileId>
   * but valid temp dirs under .staging. Grouped per profile id:
   *
   * - <rootDir>/<profileId> EXISTS: the swap completed; the temp entries are
   *   stale leftovers — removed by the normal wipe.
   * - ABSENT: recover the best valid saved state — prefer a completed .new-*
   *   candidate (fully built before the swap), then .old-*; a candidate
   *   qualifies when it is a real directory (not a symlink), its meta.json
   *   passes the existing read/validation path (readMeta), and it holds a
   *   real profile/ dir. The chosen candidate is renamed into
   *   <rootDir>/<profileId> (mode re-asserted 0700 like commit does) and
   *   the other temp entries for that profile are cleaned up by the wipe.
   * - NO candidate qualifies: fail EXPLICITLY — the best remaining candidate
   *   is still renamed into place so prepare() answers profile_unrestorable
   *   instead of silently fresh-creating an empty profile. The only saved
   *   bytes are never deleted without a recovery attempt: when even that
   *   rename fails, the temp entries are KEPT (returned in the skip set).
   *
   * Revoked profile ids (finding 3) are never recovered — their temp entries
   * are wiped with the rest, matching the revoke intent. Best-effort per
   * entry: failures are logged (metadata only) and never throw. Returns the
   * entry names the wipe must skip.
   */
  private recoverInterruptedCommits(entryNames: readonly string[]): Set<string> {
    const keep = new Set<string>();
    // Group the commit temp entries by profile id (junk names that do not
    // match the temp shape — or whose extracted id fails PROFILE_ID_RE —
    // are plain staging leftovers and fall through to the normal wipe).
    const byProfile = new Map<string, Array<{ kind: "new" | "old"; name: string }>>();
    for (const name of entryNames) {
      const match = COMMIT_TEMP_RE.exec(name);
      if (match === null) continue;
      const kind = match[1] as "new" | "old";
      const profileId = match[2] as string;
      if (!PROFILE_ID_RE.test(profileId)) continue;
      const entries = byProfile.get(profileId) ?? [];
      entries.push({ kind, name });
      byProfile.set(profileId, entries);
    }
    for (const [profileId, entries] of byProfile) {
      // A revoked profile is never resurrected — its temp entries are wiped.
      if (this.revokedProfileIds.has(profileId)) continue;
      const profileDir = path.join(this.rootDir, profileId);
      let rootExists: boolean;
      try {
        rootExists = lstatOrNull(profileDir) !== null;
      } catch {
        // Cannot determine whether the saved dir exists — keep the temp
        // entries rather than risk deleting the only saved bytes.
        this.log({ event: "profile.recovery_failed", profileId, reason: "root_unreadable" });
        for (const entry of entries) keep.add(entry.name);
        continue;
      }
      if (rootExists) continue; // stale leftovers of a completed swap — plain wipe
      // .new-* first (fully built before the swap), then .old-*; deterministic
      // name order within one kind.
      const ordered = [...entries].sort((a, b) =>
        a.kind === b.kind ? a.name.localeCompare(b.name) : a.kind === "new" ? -1 : 1,
      );
      let recovered = false;
      for (const candidate of ordered) {
        const candidatePath = path.join(this.stagingRoot, candidate.name);
        if (!this.isRecoverableCandidate(candidatePath)) continue;
        try {
          fs.renameSync(candidatePath, profileDir);
          try {
            fs.chmodSync(profileDir, 0o700);
          } catch {
            // best-effort; commit re-asserts the mode on every swap
          }
          this.log({ event: "profile.recovered", profileId, source: candidate.kind });
          recovered = true;
          break;
        } catch {
          this.log({ event: "profile.recovery_failed", profileId, reason: "rename_failed" });
          keep.add(candidate.name);
        }
      }
      if (recovered) continue;
      // No candidate validated. Fail explicitly: rename the best remaining
      // candidate into place anyway, so prepare() refuses with
      // profile_unrestorable instead of silently fresh-creating. The other
      // temp entries are wiped as leftovers once the root dir exists again.
      const fallback = ordered.find((entry) => !keep.has(entry.name));
      if (fallback === undefined) continue;
      try {
        fs.renameSync(path.join(this.stagingRoot, fallback.name), profileDir);
        this.log({
          event: "profile.recovery_failed",
          profileId,
          reason: "no_valid_candidate",
        });
      } catch {
        this.log({ event: "profile.recovery_failed", profileId, reason: "rename_failed" });
        keep.add(fallback.name);
      }
    }
    return keep;
  }

  /**
   * Whether a commit temp dir qualifies as a recoverable saved profile: a
   * real directory (not a symlink), a meta.json that passes the existing
   * read/validation path (O_NOFOLLOW open, shape + schemaVersion check),
   * and a real profile/ user-data dir (not a symlink). The full tree symlink
   * walk stays prepare()'s job — a planted link is refused at restore time.
   */
  private isRecoverableCandidate(candidateDir: string): boolean {
    let stat: fs.Stats | null;
    try {
      stat = lstatOrNull(candidateDir);
    } catch {
      return false;
    }
    if (stat === null || stat.isSymbolicLink() || !stat.isDirectory()) return false;
    try {
      this.readMeta(candidateDir);
    } catch {
      return false;
    }
    let dataStat: fs.Stats | null;
    try {
      dataStat = lstatOrNull(path.join(candidateDir, "profile"));
    } catch {
      return false;
    }
    return dataStat !== null && !dataStat.isSymbolicLink() && dataStat.isDirectory();
  }

  /**
   * Garbage-collect the store: wipe .staging (crash leftovers and temp swap
   * dirs — but never a live or in-flight session's staging dir), then remove
   * every root entry that looks like a profile id but is not in
   * keepProfileIds and not in activeProfileIds (a profile with an open
   * session must survive GC even when the Hub's keep-list does not name it,
   * e.g. across a Hub restart). Symlinked root entries are removed too
   * (unlink the link itself — rm never follows it): they are not valid
   * profiles, and prepare() would refuse them anyway. Plain non-directory
   * files are left alone. Best-effort per entry; returns the names that were
   * removed.
   */
  gc(
    keepProfileIds: readonly string[],
    activeSessionIds: readonly string[] = [],
    activeProfileIds: readonly string[] = [],
  ): { removedProfiles: string[] } {
    for (const id of keepProfileIds) {
      assertProfileId(id);
    }
    const keep = new Set(keepProfileIds);
    const activeProfiles = new Set(activeProfileIds);
    this.wipeStaging(activeSessionIds);
    const removedProfiles: string[] = [];
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(this.rootDir, { withFileTypes: true });
    } catch {
      return { removedProfiles };
    }
    for (const entry of entries) {
      const name = entry.name;
      // ".staging" is excluded explicitly (defense in depth — the alnum-first
      // PROFILE_ID_RE no longer matches leading-dot names anyway). Name
      // matching here classifies filesystem entries (domain logic), it is not
      // input validation.
      if (name === ".staging") continue;
      if (!PROFILE_ID_RE.test(name)) continue;
      if (activeProfiles.has(name)) continue;
      const full = path.join(this.rootDir, name);
      let stat: fs.Stats | null;
      try {
        stat = lstatOrNull(full);
      } catch {
        continue;
      }
      if (stat === null) continue;
      if (stat.isSymbolicLink()) {
        try {
          fs.rmSync(full, { recursive: true, force: true });
          removedProfiles.push(name);
          this.log({ event: "profile.gc_removed", profileId: name, reason: "symlink" });
        } catch {
          // best-effort
        }
        continue;
      }
      if (!stat.isDirectory()) continue;
      if (keep.has(name)) continue;
      try {
        fs.rmSync(full, { recursive: true, force: true });
        removedProfiles.push(name);
        this.log({ event: "profile.gc_removed", profileId: name, reason: "not_kept" });
      } catch {
        // best-effort
      }
    }
    return { removedProfiles };
  }

  /**
   * Round-4 finding 3: revoke one saved profile (Hub-driven cascade /
   * explicit delete). The tombstone is recorded BEFORE the bytes are
   * deleted, so an in-flight close commit is refused in any interleaving
   * (see revokedProfileIds). Best-effort like deleteProfile — never throws
   * on IO failure — except an invalid id shape, which throws like every
   * other method. Returns true when saved bytes were removed.
   */
  revokeProfile(profileId: string): boolean {
    assertProfileId(profileId);
    this.rememberRevokedProfile(profileId);
    return this.deleteProfile(profileId);
  }

  /** Whether the Hub has revoked this profile id (see revokedProfileIds). */
  isProfileRevoked(profileId: string): boolean {
    return this.revokedProfileIds.has(profileId);
  }

  /** Record a revocation tombstone, bounded (oldest evicted — ids are never reused). */
  private rememberRevokedProfile(profileId: string): void {
    if (this.revokedProfileIds.has(profileId)) return;
    this.revokedProfileIds.add(profileId);
    while (this.revokedProfileIds.size > ProfileStore.MAX_REVOKED_PROFILE_IDS) {
      const oldest = this.revokedProfileIds.values().next();
      if (oldest.done === true) break;
      this.revokedProfileIds.delete(oldest.value);
    }
  }

  /**
   * Delete one saved profile. Returns true when something was removed, false
   * when absent. Best-effort (never throws on IO failure, logs instead) —
   * except an invalid id shape, which throws like every other method. rmSync
   * lstats the path: a symlinked entry is unlinked itself, never followed.
   */
  deleteProfile(profileId: string): boolean {
    assertProfileId(profileId);
    const profileDir = path.join(this.rootDir, profileId);
    let stat: fs.Stats | null;
    try {
      stat = lstatOrNull(profileDir);
    } catch {
      this.log({ event: "profile.delete_failed", profileId });
      return false;
    }
    if (stat === null) return false;
    try {
      fs.rmSync(profileDir, { recursive: true, force: true });
      this.log({ event: "profile.deleted", profileId });
      return true;
    } catch {
      this.log({ event: "profile.delete_failed", profileId });
      return false;
    }
  }

  /**
   * Names of the saved profiles: root entries matching PROFILE_ID_RE (excluding
   * ".staging") that are real directories, not symlinks. Sorted for
   * determinism. Best-effort: an unreadable rootDir yields an empty list.
   */
  listProfileIds(): string[] {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(this.rootDir, { withFileTypes: true });
    } catch {
      return [];
    }
    const ids: string[] = [];
    for (const entry of entries) {
      const name = entry.name;
      if (name === ".staging") continue;
      if (!PROFILE_ID_RE.test(name)) continue;
      let stat: fs.Stats | null;
      try {
        stat = lstatOrNull(path.join(this.rootDir, name));
      } catch {
        continue;
      }
      if (stat === null || stat.isSymbolicLink() || !stat.isDirectory()) continue;
      ids.push(name);
    }
    return ids.sort();
  }

  /**
   * Read and validate <profileDir>/meta.json. Any read, parse or shape failure
   * is "profile_unrestorable": a saved profile whose meta cannot be trusted is
   * never restored. The file is opened ONCE with O_RDONLY|O_NOFOLLOW (a
   * symlinked meta.json fails the open with ELOOP) and read through the open
   * descriptor after fstat — the checked inode is the read inode, so the file
   * cannot be swapped between check and read (the captureRecording pattern in
   * sessions.ts). The read is bounded to st.size + 1 bytes.
   *
   * R09 diagnostics: when profileId/sessionId are provided (the prepare()
   * path), every silent refusal branch emits profile.prepare_rejected with a
   * fixed reason code and the DTO field path (never values). The crash-recovery
   * path (isRecoverableCandidate) passes no context — it classifies candidates
   * silently by design.
   */
  private readMeta(profileDir: string, profileId?: string, sessionId?: string): ProfileMetaDto {
    const raw = this.readMetaFile(path.join(profileDir, "meta.json"), profileId, sessionId);
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(raw);
    } catch {
      if (profileId !== undefined && sessionId !== undefined) {
        this.logPrepareRejected(profileId, sessionId, "meta_corrupt_json");
      }
      throw new ProfileStoreError(
        "profile meta corrupt",
        "profile_unrestorable",
        undefined,
        "meta_corrupt_json",
      );
    }
    const parsed = ProfileMetaDto.validate(parsedJson);
    if (!parsed.ok) {
      // Metadata only: the first issue's field path, never the value.
      const field = parsed.issues[0]?.path;
      if (profileId !== undefined && sessionId !== undefined) {
        this.logPrepareRejected(profileId, sessionId, "meta_invalid_shape", field);
      }
      throw new ProfileStoreError(
        "profile meta corrupt",
        "profile_unrestorable",
        undefined,
        "meta_invalid_shape",
      );
    }
    return parsed.value;
  }

  /** Open-once O_NOFOLLOW read of one meta.json (see readMeta). */
  private readMetaFile(metaPath: string, profileId?: string, sessionId?: string): string {
    let fd: number;
    try {
      fd = fs.openSync(metaPath, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
    } catch {
      if (profileId !== undefined && sessionId !== undefined) {
        this.logPrepareRejected(profileId, sessionId, "meta_unreadable_open");
      }
      throw new ProfileStoreError(
        "profile meta unreadable",
        "profile_unrestorable",
        undefined,
        "meta_unreadable_open",
      );
    }
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.size > MAX_META_BYTES) {
        if (profileId !== undefined && sessionId !== undefined) {
          this.logPrepareRejected(profileId, sessionId, "meta_unreadable_stat");
        }
        throw new ProfileStoreError(
          "profile meta unreadable",
          "profile_unrestorable",
          undefined,
          "meta_unreadable_stat",
        );
      }
      const buffer = Buffer.alloc(st.size + 1);
      let total = 0;
      while (total <= st.size) {
        const n = fs.readSync(fd, buffer, total, buffer.length - total, total);
        if (n === 0) break;
        total += n;
      }
      if (total !== st.size) {
        // Shrank or grew mid-read — discard.
        if (profileId !== undefined && sessionId !== undefined) {
          this.logPrepareRejected(profileId, sessionId, "meta_unreadable_read");
        }
        throw new ProfileStoreError(
          "profile meta unreadable",
          "profile_unrestorable",
          undefined,
          "meta_unreadable_read",
        );
      }
      return buffer.subarray(0, total).toString("utf8");
    } finally {
      try {
        fs.closeSync(fd);
      } catch {
        // already closed
      }
    }
  }

  /**
   * Iterative lstat walk of a tree (round-5 finding 1). Throws
   * ProfileStoreError(message, "profile_unrestorable") on the FIRST unsafe
   * entry found — at any depth, including the root itself — carrying the
   * entry's path relative to the walked root in `entry` (metadata only, for
   * the structured log event). An entry is unsafe when it is:
   *   - a symlink (a planted link must never be followed by a later copy);
   *   - NOT a regular file or directory (FIFO, socket, device, … — a special
   *     file can hang cpSync or fail raw fs with an unstructured error);
   *   - a regular file with link count > 1 (a hardlink — hardlinks look like
   *     regular files and are copied, silently persisting host content).
   * Raw fs errors (an entry vanishing mid-walk, an unreadable dir) propagate
   * to the caller, which maps them to its own error.
   * readdirSync(withFileTypes) supplies the names; the lstat per entry is the
   * authoritative type check (dirent types can be DT_UNKNOWN on some filesystems).
   */
  private assertTreeEntriesSafe(root: string, message: string): void {
    const stack: string[] = [root];
    while (stack.length > 0) {
      const current = stack.pop() as string;
      const st = fs.lstatSync(current);
      if (st.isSymbolicLink()) {
        throw new ProfileStoreError(message, "profile_unrestorable", path.relative(root, current));
      }
      if (!st.isDirectory() && !st.isFile()) {
        // FIFO, socket, device, … — never a valid profile entry.
        throw new ProfileStoreError(message, "profile_unrestorable", path.relative(root, current));
      }
      if (st.isFile() && st.nlink > 1) {
        // A hardlinked regular file: the same inode is reachable from
        // outside the profile tree, so copying it could persist host content.
        throw new ProfileStoreError(message, "profile_unrestorable", path.relative(root, current));
      }
      if (!st.isDirectory()) continue;
      for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
        stack.push(path.join(current, entry.name));
      }
    }
  }
}
