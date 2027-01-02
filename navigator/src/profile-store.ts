import { randomBytes } from "node:crypto";
import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as path from "node:path";
import {
  BROWSER_LOCALE_MESSAGE,
  BROWSER_TIMEZONE_MESSAGE,
  type BrowserProfileStatus,
  isValidIanaTimezone,
  LOCALE_BCP47_RE,
  MAX_LOCALE_LENGTH,
  MAX_TIMEZONE_LENGTH,
} from "@muzzle/protocol/browser-dto";
import { DEFAULT_PROFILE_STORE_QUOTAS } from "@muzzle/protocol/vocabulary";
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
  Min,
  Validator,
} from "@muzzle/validator";

/**
 * Navigator ProfileStore: the navigator-side persistent profile store for
 * "persistent browser sessions".
 *
 * The store lives inside the navigator supervisor process (uid 1000, ambient
 * CAP_DAC_OVERRIDE in the production compose) on a dedicated persistent Docker
 * volume mounted at rootDir (e.g. /var/lib/navigator/profiles). It owns the
 * lifecycle of per-profile Firefox user-data dirs:
 *
 *   <rootDir>/<profileId>/            saved profile dir, mode 0700
 *   <rootDir>/<profileId>/profile/    the Firefox user-data dir
 *   <rootDir>/<profileId>/meta.json   { schemaVersion, browserVersion, fingerprint,
 *                                       locale?, timezone? }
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
 *   must never be followed or persisted by a later copy;
 * - meta.json is opened ONCE with O_RDONLY|O_NOFOLLOW and read through the
 *   open descriptor after fstat (the captureRecording pattern in sessions.ts):
 *   the checked inode is the read inode, no stat-then-read TOCTOU;
 * - a staging tree containing an unsafe entry (symlink, special file,
 *   hardlink) at commit time is wiped, never saved;
 * - the profile swap is rename-based on one filesystem (atomic), with
 *   best-effort rollback on mid-swap failure;
 * - per-profile and store-wide BYTE + INODE quotas are enforced at commit
 *   time: a session whose staged tree would exceed its quota fails CLOSED
 *   with "profile_storage_quota_exceeded" — never silently truncated — and
 *   the previous committed profile stays intact (the check runs before any
 *   rename). The code is distinct from the Hub-side "profile_quota_exceeded"
 *   (the per-exclave profile COUNT cap);
 * - usage accounting walks are bounded and ASYNC: they yield to the event
 *   loop every WALK_YIELD_EVERY entries and carry hard depth/entry caps — a
 *   tree that cannot be fully accounted fails closed instead of being
 *   waved through;
 * - orphaned staging dirs and commit temp entries older than the staging
 *   TTL are reclaimed opportunistically (prepare/commit sweep); sessions
 *   the store itself tracks as live are never reclaimed, and a sweep never
 *   touches commit temp entries while a commit swap is in flight (a
 *   mid-swap store looks exactly like an interrupted commit);
 * - ENOSPC/EDQUOT during the commit swap rolls back and answers a clean
 *   profile_io (reason "disk_exhausted") with the previous committed
 *   profile intact;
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

export type ProfileStoreErrorCode =
  | "profile_unrestorable"
  | "profile_io"
  | "profile_storage_quota_exceeded";

/**
 * Store quotas. All values are hard caps; 0 DISABLES the
 * respective cap (operator opt-out, documented in docs/design/navigator.md).
 * Defaults are sized against a Firefox user-data dir with the transient
 * caches stripped at commit (typically tens of MB): 512 MiB / 65k entries
 * per profile, 8 GiB / 1M entries store-wide, 1 h orphan-staging TTL.
 * Env knobs (parsed with @muzzle/validator DTOs in ./env.ts, wired in
 * main.ts): NAVIGATOR_PROFILE_QUOTA_BYTES, NAVIGATOR_PROFILE_QUOTA_INODES,
 * NAVIGATOR_PROFILES_QUOTA_BYTES, NAVIGATOR_PROFILES_QUOTA_INODES,
 * NAVIGATOR_PROFILE_STAGING_TTL_SECONDS.
 */
export interface ProfileStoreQuotas {
  /** Per-profile byte cap on the staged tree + meta.json at commit. 0 = disabled. */
  profileBytes: number;
  /** Per-profile entry (file + dir) cap on the staged tree at commit. 0 = disabled. */
  profileInodes: number;
  /** Store-wide byte cap: all saved profiles + the committing staging tree. 0 = disabled. */
  storeBytes: number;
  /** Store-wide entry cap (same accounting as storeBytes). 0 = disabled. */
  storeInodes: number;
  /** Orphan staging/commit-temp reclamation TTL in ms. 0 = disabled. */
  stagingTtlMs: number;
}

/**
 * Constructor-opt shape for the quotas (AGENTS.md: structured configuration
 * goes through a @muzzle/validator DTO, never handwritten typeof/Number
 * checks). Absent fields take DEFAULT_PROFILE_STORE_QUOTAS; a present field
 * must be a non-negative integer — a misconfigured quota is a plain Error
 * (deployment error), like a non-absolute rootDir, never a silent disable.
 */
class ProfileQuotasDto extends Validator {
  @Min(0)
  @IsInt()
  @IsOptional()
  profileBytes?: number;

  @Min(0)
  @IsInt()
  @IsOptional()
  profileInodes?: number;

  @Min(0)
  @IsInt()
  @IsOptional()
  storeBytes?: number;

  @Min(0)
  @IsInt()
  @IsOptional()
  storeInodes?: number;

  @Min(0)
  @IsInt()
  @IsOptional()
  stagingTtlMs?: number;
}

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
   * persisted in meta.json, so every restore presents the same identity —
   * except a restore whose saved fingerprint declares a known OS different
   * from the host OS, which returns a freshly drawn host-OS fingerprint
   * instead (the next commit persists it; see prepare()).
   */
  fingerprint: Record<string, unknown>;
  status: BrowserProfileStatus;
  /**
   * Egress identity: the profile's FROZEN locale/timezone from meta.json.
   * Present on "restored" when the profile was created/committed with
   * resolved values; absent on "created" (nothing stored yet) and on profiles
   * saved before these fields existed or during an exclave fallback (they
   * adopt the live values on the next open and freeze them at that commit).
   * On restore these values win over the incoming per-open ones.
   */
  locale?: string;
  timezone?: string;
}

/**
 * The host OS in Camoucat/fpgen terms, derived from process.platform:
 * win32 -> "windows", darwin -> "macos", everything else -> "linux".
 * Exported for the launch options (session-service pins Camoucat's `os`
 * to it so ephemeral sessions draw a host-consistent identity) and for
 * the unit tests (the platform parameter keeps them hermetic).
 */
export type HostOs = "linux" | "windows" | "macos";

export function detectHostOs(platform: string = process.platform): HostOs {
  if (platform === "win32") return "windows";
  if (platform === "darwin") return "macos";
  return "linux";
}

/**
 * The fpgen label a generated fingerprint's top-level `os` field carries
 * for each host OS ("Linux"/"Windows"/"macOS"). The labels differ from the
 * HostOs names only by case, which is why fingerprintDeclaredOs compares
 * case-insensitively. Exported for the unit tests that build fake
 * fingerprints.
 */
export const FPGEN_OS_LABELS: Readonly<Record<HostOs, string>> = {
  linux: "Linux",
  windows: "Windows",
  macos: "macOS",
};

/**
 * The OS a stored fingerprint declares — its top-level fpgen `os` field,
 * compared case-insensitively ("Linux"/"linux" both resolve to "linux") —
 * or null when the fingerprint carries no recognizable OS. Opaque/partial
 * fakes ({ seed: ... }) and older profiles without the field are never
 * migrated on that basis.
 *
 * Domain logic on an opaque passthrough object, not DTO-shaped wire input
 * (AGENTS.md documented exception): the fingerprint is deliberately opaque
 * to the navigator (drawn by camoucore, merged by the launcher), so its
 * internal fields are read here only to make the migration decision.
 */
export function fingerprintDeclaredOs(fingerprint: Record<string, unknown>): HostOs | null {
  const raw = fingerprint.os;
  if (typeof raw !== "string") return null;
  // Case-insensitive: the fpgen labels (FPGEN_OS_LABELS) differ from these
  // names only by case, so one lowercased comparison covers both spellings.
  const lower = raw.toLowerCase();
  if (lower === "linux") return "linux";
  if (lower === "windows") return "windows";
  if (lower === "macos") return "macos";
  return null;
}

/**
 * The default fingerprint generator: camoucore's own generateFingerprint
 * (the same function the launcher calls when no fingerprint is passed, so a
 * profile's identity is drawn from exactly the distribution ephemeral
 * sessions get). camoucore is camoucat's pinned dependency and the camoucat
 * wrapper root does not re-export generateFingerprint, so it is resolved
 * through camoucat's own module path: createRequire(import.meta.resolve(
 * "camoucat")) walks the standard Node resolution chain from inside the
 * camoucat package to its sibling camoucore package — works with bun's
 * isolated linker and hoisted layouts, and declares NO new dependency.
 * Loaded lazily on first use: importing "camoucat" (sessions.ts does this at
 * module load) is what points fpgen at the configured model dir
 * (CAMOUCAT_FPGEN_DATA); unit tests inject a fake generator instead.
 *
 * The draw is pinned to the HOST OS: a controlled A/B on the production
 * host (minik, Camoucat 0.5.12, bundled UBO excluded) showed cross-OS
 * identities break the Cloudflare Turnstile login challenge — 5/5 Windows
 * fingerprints failed on the Linux host (403, no login form) while 4/4
 * Linux fingerprints passed (403 -> 200, login form rendered); the
 * OS/platform identity is the discriminator, not the GPU or locale. camoucore
 * would otherwise happily draw a Windows identity on a Linux host (its
 * default os set is the host OS plus Windows on Linux), so the condition
 * is explicit here and in the launch options (session-service.ts).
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
    // Host-consistent draw (see the section comment above): pin the fpgen
    // condition to the host OS instead of the unconditional cross-OS draw.
    defaultGenerator = () => mod.generateFingerprint({ os: detectHostOs() });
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
   * The fingerprint must be a NON-EMPTY object — an empty {} fingerprint is
   * a corrupt saved profile (camoucore's fromFpgen would misapply it),
   * refused as profile_unrestorable instead of restored.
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
   * Egress identity: the profile's FROZEN resolved locale/timezone, written
   * additively at commit (no schemaVersion bump — unknown keys are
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
   * Profile ids the Hub has REVOKED (secret/source/exclave cascade or
   * explicit browser_profile_delete). The tombstone is recorded BEFORE the
   * saved bytes are deleted (revokeProfile), so an in-flight close commit is
   * refused in ANY interleaving: commit-then-delete lets the delete remove
   * the committed bytes; delete-then-commit is refused here. prepare() and
   * commit() both refuse a revoked id, so a late open cannot launch deleted
   * bytes and a late close cannot resurrect them. Bounded: the Hub mints a
   * fresh opaque id for every new profile (ids are never reused), so
   * evicting the OLDEST tombstones cannot re-open a race for a live id.
   */
  private readonly revokedProfileIds = new Set<string>();
  /** Bound on the revocation tombstone set (see revokedProfileIds). */
  private static readonly MAX_REVOKED_PROFILE_IDS = 1024;

  /** Resolved quotas (defaults merged in the constructor). */
  private readonly quotas: ProfileStoreQuotas;

  /**
   * Session ids whose staging dir is LIVE (prepared, not yet
   * committed/discarded). The opportunistic TTL sweep never reclaims these —
   * age alone must never delete a live session's user-data dir. Tracking is
   * store-local (prepare adds, commit/discardStaging remove) so the sweep
   * needs no caller-provided active list.
   */
  private readonly liveStagingSessions = new Set<string>();

  /**
   * Commit serialization. The quota check + swap section of
   * commit() runs under this promise-chain mutex so two concurrent closes
   * cannot both pass the store-wide quota check against the same saved
   * bytes (each would walk the store before the other's swap lands).
   */
  private commitQueue: Promise<void> = Promise.resolve();

  /**
   * True while a commit holds the mutex (quota walk + swap). A
   * mid-swap store (old profile moved aside, .new-* not yet renamed in)
   * looks EXACTLY like an interrupted commit to recoverInterruptedCommits —
   * sweeps must not run recovery or touch commit temp entries in that
   * window, or they would race the in-flight swap.
   */
  private commitInFlight = false;

  /**
   * Test seam (disk-exhaustion test; same injectable-seam pattern as
   * generateFingerprint): when set, the commit swap throws this error at
   * the meta.json write — the realistic ENOSPC point, AFTER the staging tree
   * has been renamed into the temp dir, so the rollback path is exercised.
   * Cleared after one use. Tests assign it through a cast AFTER construction
   * (the fault must fire on a later commit, not the first); never set in
   * production.
   */
  private failNextCommitSwapWith: Error | null = null;

  constructor(opts: {
    rootDir: string;
    browserVersion: string;
    log?: (fields: Record<string, unknown>) => void;
    /** Test seam: replace the camoucore fpgen draw with a fake. */
    generateFingerprint?: () => Record<string, unknown>;
    /** Quotas; absent fields take DEFAULT_PROFILE_STORE_QUOTAS. */
    quotas?: Partial<ProfileStoreQuotas>;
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
    // Quotas: DTO-validated (a present-but-invalid value is a deployment
    // error, never a silent disable); absent fields take the defaults.
    const quotasParsed = ProfileQuotasDto.validate(opts.quotas ?? {});
    if (!quotasParsed.ok) {
      throw new Error(
        `ProfileStore quotas invalid: ${quotasParsed.issues[0]?.message ?? "unknown"}`,
      );
    }
    const q = quotasParsed.value;
    this.quotas = {
      profileBytes: q.profileBytes ?? DEFAULT_PROFILE_STORE_QUOTAS.profileBytes,
      profileInodes: q.profileInodes ?? DEFAULT_PROFILE_STORE_QUOTAS.profileInodes,
      storeBytes: q.storeBytes ?? DEFAULT_PROFILE_STORE_QUOTAS.storeBytes,
      storeInodes: q.storeInodes ?? DEFAULT_PROFILE_STORE_QUOTAS.storeInodes,
      stagingTtlMs: q.stagingTtlMs ?? DEFAULT_PROFILE_STORE_QUOTAS.stagingTtlMs,
    };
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
   * Emit the metadata-only profile.prepare_rejected structured log (when
   * profileId/sessionId context is provided — the crash-recovery path
   * classifies candidates silently by design) and throw the matching
   * profile_unrestorable refusal. The reason is a fixed machine-readable code
   * carried into both the log and the error; field is an optional DTO field
   * path (never values). Branches that log their own explicit event
   * (unsafe_entry_rejected, empty_data_dir_rejected, revoked_refused) do NOT
   * come through here — no double-log.
   */
  private rejectPrepare(
    profileId: string | undefined,
    sessionId: string | undefined,
    reason: string,
    message: string,
    field?: string,
  ): never {
    if (profileId !== undefined && sessionId !== undefined) {
      this.log({
        event: "profile.prepare_rejected",
        profileId,
        sessionId,
        reason,
        ...(field !== undefined ? { field } : {}),
      });
    }
    throw new ProfileStoreError(message, "profile_unrestorable", undefined, reason);
  }

  /**
   * Prepare the user-data dir for one session of one profile.
   *
   * - No saved profile: fresh staging dir + a freshly drawn fpgen fingerprint
   *   (the full object the launcher expects), status "created".
   * - Saved profile present: the meta.json is read through an O_NOFOLLOW open
   *   (symlinked meta refused), shape- and browser-version-checked, the saved
   *   tree is walked with lstat (ANY symlink refuses the restore), then copied
   *   into a fresh staging dir; status "restored" with the saved fingerprint —
   *   unless that fingerprint declares a known OS different from the host OS,
   *   in which case a fresh host-OS fingerprint is drawn and returned instead
   *   (host-consistent migration, persisted by the next commit; see below).
   *
   * A stale staging dir from a crashed session is removed first — it must
   * never be reused.
   */
  prepare(profileId: string, sessionId: string): PreparedProfile {
    assertProfileId(profileId);
    assertSessionId(sessionId);
    // Opportunistic orphan sweep (bounded: top-level readdir + one lstat
    // per entry, never a deep walk; live sessions and in-flight commit temp
    // entries are never touched).
    this.reclaimStaleStaging();
    // A revoked profile id is never launched: an open in flight when the
    // Hub revoked the profile must not restore deleted bytes or fresh-create
    // under a revoked id (a later commit would resurrect them).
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
      this.rejectPrepare(profileId, sessionId, "profile_dir_unreadable", "profile dir unreadable");
    }

    if (profileStat === null) {
      // No saved profile yet: fresh staging dir + a freshly drawn full fpgen
      // fingerprint (persisted at commit, reused on every restore). A
      // generator failure fails the open closed — never a partial/placeholder
      // fingerprint, which camoucore would feed to fromFpgen and misapply.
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
      this.liveStagingSessions.add(sessionId);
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
      this.rejectPrepare(
        profileId,
        sessionId,
        "browser_version_mismatch",
        "profile browser version mismatch",
      );
    }

    const userDataDir = path.join(profileDir, "profile");
    let dataStat: fs.Stats | null;
    try {
      dataStat = lstatOrNull(userDataDir);
    } catch {
      this.rejectPrepare(
        profileId,
        sessionId,
        "data_dir_unreadable",
        "profile data dir unreadable",
      );
    }
    if (dataStat === null) {
      // meta.json without its user-data dir is a corrupt saved profile.
      this.rejectPrepare(profileId, sessionId, "data_dir_missing", "profile data dir missing");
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
    // An EMPTY profile/ user-data dir is a corrupt saved
    // profile — a real Firefox profile always has content. Refuse to restore
    // instead of silently launching a fresh browser under a saved identity.
    let dataEntries: string[];
    try {
      dataEntries = fs.readdirSync(userDataDir);
    } catch {
      this.rejectPrepare(
        profileId,
        sessionId,
        "data_dir_unreadable",
        "profile data dir unreadable",
      );
    }
    if (dataEntries.length === 0) {
      this.log({ event: "profile.empty_data_dir_rejected", profileId, sessionId });
      throw new ProfileStoreError("profile data dir is empty", "profile_unrestorable");
    }

    // Tree-safety protection: walk the saved tree with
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
      this.rejectPrepare(
        profileId,
        sessionId,
        "data_dir_unreadable",
        "profile data dir unreadable",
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
    // Host-consistent fingerprint migration: a saved profile whose stored
    // fingerprint declares a KNOWN OS different from the host OS presents an
    // identity the host cannot back (the Turnstile A/B in the generator
    // comment above: Windows fingerprints fail the login challenge on a
    // Linux host). Keep the profile data/cookies, draw a fresh host-OS
    // fingerprint with the same generator profile creation uses, and return
    // it in PreparedProfile — the next commit persists it in meta.json.
    // Fingerprints without a recognizable os field (opaque { seed: ... }
    // fakes, older profiles) and fingerprints already matching the host OS
    // (case-insensitive) are restored unchanged: fingerprint continuity.
    let fingerprint = meta.fingerprint;
    const declaredOs = fingerprintDeclaredOs(meta.fingerprint);
    const hostOs = detectHostOs();
    if (declaredOs !== null && declaredOs !== hostOs) {
      let migrated: Record<string, unknown> | null = null;
      try {
        const gen = this.generateFingerprintOpt ?? loadDefaultFingerprintGenerator();
        migrated = gen();
      } catch (err) {
        // Best-effort migration: a generator outage must not make a
        // previously restorable profile unrestorable — fall back to the
        // saved fingerprint (the pre-migration behavior) and retry on the
        // next open. Metadata-only log, same shape as the creation-path
        // fingerprint_generation_failed event.
        this.log({
          event: "profile.fingerprint_migration_failed",
          profileId,
          sessionId,
          reason: err instanceof Error ? err.message : String(err),
        });
      }
      if (migrated !== null) {
        fingerprint = migrated;
        this.log({
          event: "profile.fingerprint_migrated",
          profileId,
          sessionId,
          fromOs: declaredOs,
          toOs: hostOs,
        });
      }
    }
    this.log({ event: "profile.prepared", profileId, sessionId, status: "restored" });
    this.liveStagingSessions.add(sessionId);
    return {
      stagingDir,
      fingerprint,
      status: "restored",
      // The frozen egress identity rides back to the session so a
      // restore prefers it over the incoming per-open values.
      ...(meta.locale !== undefined ? { locale: meta.locale } : {}),
      ...(meta.timezone !== undefined ? { timezone: meta.timezone } : {}),
    };
  }

  /**
   * Save the session's staging tree as the new saved profile (atomic swap).
   *
   * Transient caches/locks are stripped, the tree is walked for unsafe
   * entries (a tainted tree is wiped, never saved), then renamed into a temp
   * dir next to .staging, meta.json is written, and the temp dir is renamed
   * over <rootDir>/<profileId> (same filesystem, so each rename is atomic).
   * A mid-swap failure rolls back best-effort: the previous saved profile is
   * put back and the session's tree is returned to its staging dir.
   *
   * ASYNC — before any rename, the staged tree and the rest of the store are
   * accounted with a bounded, event-loop-yielding walk and checked against
   * the configured quotas (see the module header for the fail-closed
   * contract). The check + swap run under a promise-chain mutex so two
   * concurrent closes cannot both pass the store-wide check against the same
   * saved bytes.
   */
  async commit(
    profileId: string,
    sessionId: string,
    meta: {
      browserVersion: string;
      fingerprint: Record<string, unknown>;
      /**
       * Egress identity: the session's EFFECTIVE resolved
       * locale/timezone, frozen additively into meta.json. Absent (a
       * fallback open carried none) writes nothing — the profile is not
       * poisoned with the en-US/UTC defaults and adopts live values on its
       * next restore.
       */
      locale?: string;
      timezone?: string;
    },
  ): Promise<void> {
    assertProfileId(profileId);
    assertSessionId(sessionId);
    // Opportunistic orphan sweep (see prepare) — runs before the mutex so a
    // slow quota walk never delays reclamation.
    this.reclaimStaleStaging();
    // Defense in depth behind teardownSession's own check: a revoked profile
    // is never committed — the staging dir is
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

    // Strip transient caches/locks FIRST — they never persist into a saved
    // profile, and some are symlinks BY DESIGN (Firefox creates .parentlock
    // as a symlink on Linux), so walking before stripping would refuse every
    // real Firefox profile. rmSync never follows symlinks (a planted link is
    // unlinked itself), so stripping is safe; the walk below then covers
    // exactly the tree that gets persisted.
    for (const name of TRANSIENT_ENTRY_NAMES) {
      fs.rmSync(path.join(stagingDir, name), { recursive: true, force: true });
    }

    // Tree-safety walk over what remains: a tainted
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

    // Validate the meta.json payload against ProfileMetaDto BEFORE any
    // atomic swap/promotion: an invalid meta must fail at SAVE time (the
    // close answers profileSaved:false) rather than producing an
    // unrestorable profile on reopen. The payload is built exactly as it
    // will be written to disk and validated through the same DTO the restore
    // path uses — a profile that would fail prepare() can never be
    // committed. Fail-closed: no temp dirs are created yet.
    const metaPayload = {
      schemaVersion: PROFILE_SCHEMA_VERSION,
      browserVersion: meta.browserVersion,
      fingerprint: meta.fingerprint,
      // Additive frozen egress identity (absent -> not written).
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

    const metaJson = JSON.stringify(metaPayload, null, 2);

    // Quota check + swap under the commit mutex (see the
    // commitQueue/commitInFlight fields). The check runs BEFORE any rename,
    // so an over-quota or unaccountable tree fails closed with the previous
    // committed profile fully intact.
    const previous = this.commitQueue;
    let release = (): void => {};
    this.commitQueue = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    this.commitInFlight = true;
    try {
      await this.assertWithinQuotas(profileId, stagingDir, Buffer.byteLength(metaJson));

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
        if (this.failNextCommitSwapWith !== null) {
          // Test seam: simulate a mid-swap failure (ENOSPC at the meta write).
          const seam = this.failNextCommitSwapWith;
          this.failNextCommitSwapWith = null;
          throw seam;
        }
        // Explicit mode — the meta write must not depend on the
        // process umask (mechanical invariant gate). Profile metadata is
        // owner-only like the profile directory itself (0700 below).
        fs.writeFileSync(path.join(newDir, "meta.json"), metaJson, { mode: 0o600 });
        fs.chmodSync(newDir, 0o700);

        // Atomic swap: move the old saved profile aside, rename the new one into
        // place, then drop the old one. Both renames stay on the same filesystem
        // (.staging lives under rootDir), so each is atomic.
        if (lstatOrNull(profileDir) !== null) {
          oldDir = path.join(
            this.stagingRoot,
            `.old-${profileId}-${randomBytes(4).toString("hex")}`,
          );
          fs.renameSync(profileDir, oldDir);
        }
        fs.renameSync(newDir, profileDir);
      } catch (err) {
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
        // Disk exhaustion fail-closed: ENOSPC/EDQUOT during the swap is a
        // clean, coded io failure (reason "disk_exhausted") after the
        // rollback above restored the previous committed profile.
        const errno = (err as NodeJS.ErrnoException | null)?.code;
        if (errno === "ENOSPC" || errno === "EDQUOT") {
          this.log({ event: "profile.commit_disk_exhausted", profileId, sessionId });
          throw new ProfileStoreError(
            "profile commit failed: disk exhausted",
            "profile_io",
            undefined,
            "disk_exhausted",
          );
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
      this.liveStagingSessions.delete(sessionId);
      this.log({ event: "profile.committed", profileId, sessionId });
    } finally {
      this.commitInFlight = false;
      release();
    }
  }

  /**
   * Log profile.quota_exceeded (metadata only) and throw the matching
   * profile_storage_quota_exceeded refusal — the repeated quota-gate branch
   * shape. The scope is a fixed machine-readable code carried into both the
   * log and the error reason.
   */
  private rejectQuota(
    profileId: string,
    scope: "profile_bytes" | "profile_inodes" | "store_bytes" | "store_inodes",
    message: string,
  ): never {
    this.log({ event: "profile.quota_exceeded", profileId, scope });
    throw new ProfileStoreError(message, "profile_storage_quota_exceeded", undefined, scope);
  }

  /**
   * Quota gate for one commit, run under the commit mutex BEFORE any rename.
   * Accounted usage:
   *   - per-profile: the staged tree (post transient-strip, post safety
   *     walk — so no symlinks are followed) + the meta.json payload bytes;
   *   - store-wide: every OTHER saved profile dir (the target profile's old
   *     tree is excluded — the swap frees it) + the staged tree + meta.
   * The .staging area is otherwise EXCLUDED from store-wide accounting:
   * other live sessions' in-flight trees are bounded by (session concurrency
   * x per-profile quota) and stale ones are reclaimed by the TTL sweep —
   * walking them mid-write would give inconsistent counts anyway.
   * Fails closed (see the module header): an over-quota or unaccountable
   * tree throws profile_storage_quota_exceeded with a fixed reason; a raw fs
   * error mid-walk maps to profile_io. Never truncates, never partially
   * commits.
   */
  private async assertWithinQuotas(
    profileId: string,
    stagingDir: string,
    metaBytes: number,
  ): Promise<void> {
    const q = this.quotas;
    if (
      q.profileBytes === 0 &&
      q.profileInodes === 0 &&
      q.storeBytes === 0 &&
      q.storeInodes === 0
    ) {
      return; // every cap disabled — no walk needed
    }
    let staged: { bytes: number; inodes: number };
    let others: { bytes: number; inodes: number };
    try {
      staged = await this.walkUsage(stagingDir);
      others = await this.walkSavedProfilesUsage(profileId);
    } catch (err) {
      if (err instanceof ProfileStoreError) throw err; // walk-cap refusal
      // Raw fs error mid-walk (entry vanished, unreadable dir): fail closed
      // — usage that cannot be accounted must not be waved through.
      this.log({ event: "profile.quota_accounting_failed", profileId });
      throw new ProfileStoreError(
        "profile quota accounting failed",
        "profile_io",
        undefined,
        "usage_walk_failed",
      );
    }
    const bytes = staged.bytes + metaBytes;
    const inodes = staged.inodes;
    if (q.profileBytes > 0 && bytes > q.profileBytes) {
      this.rejectQuota(profileId, "profile_bytes", "profile exceeds its byte quota");
    }
    if (q.profileInodes > 0 && inodes > q.profileInodes) {
      this.rejectQuota(profileId, "profile_inodes", "profile exceeds its inode quota");
    }
    const storeBytes = others.bytes + bytes;
    const storeInodes = others.inodes + inodes;
    if (q.storeBytes > 0 && storeBytes > q.storeBytes) {
      this.rejectQuota(profileId, "store_bytes", "profile store exceeds its byte quota");
    }
    if (q.storeInodes > 0 && storeInodes > q.storeInodes) {
      this.rejectQuota(profileId, "store_inodes", "profile store exceeds its inode quota");
    }
  }

  /**
   * Bounded, async usage walk of one tree. Iterative (explicit stack — no
   * recursion depth risk), lstat-only (symlinks are seen as links, never
   * followed), yields to the event loop every WALK_YIELD_EVERY entries so a
   * huge tree cannot block the control API, and carries hard caps: exceeding
   * WALK_MAX_DEPTH or WALK_MAX_ENTRIES throws ProfileStoreError
   * ("profile_storage_quota_exceeded", reason "usage_walk_capped") — a tree
   * too big to account is refused, never silently under-counted. Bytes count
   * regular-file st.size only (directory st.size is filesystem-specific);
   * inodes count every entry (file, dir, link). Raw fs errors propagate to
   * the caller.
   */
  private async walkUsage(root: string): Promise<{ bytes: number; inodes: number }> {
    let bytes = 0;
    let inodes = 0;
    let visited = 0;
    const stack: Array<{ current: string; depth: number }> = [{ current: root, depth: 0 }];
    while (stack.length > 0) {
      const { current, depth } = stack.pop() as { current: string; depth: number };
      const st = fs.lstatSync(current);
      inodes += 1;
      if (st.isFile()) bytes += st.size;
      if (st.isDirectory()) {
        if (depth >= ProfileStore.WALK_MAX_DEPTH) {
          throw new ProfileStoreError(
            "profile tree too deep to account",
            "profile_storage_quota_exceeded",
            undefined,
            "usage_walk_capped",
          );
        }
        for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
          stack.push({ current: path.join(current, entry.name), depth: depth + 1 });
        }
      }
      visited += 1;
      if (visited > ProfileStore.WALK_MAX_ENTRIES) {
        throw new ProfileStoreError(
          "profile tree too large to account",
          "profile_storage_quota_exceeded",
          undefined,
          "usage_walk_capped",
        );
      }
      if (visited % ProfileStore.WALK_YIELD_EVERY === 0) {
        // Yield to the event loop: a huge tree must not block the control
        // API for the duration of the walk.
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
    }
    return { bytes, inodes };
  }

  /** Hard caps for walkUsage (see there). */
  private static readonly WALK_MAX_DEPTH = 64;
  private static readonly WALK_MAX_ENTRIES = 1_000_000;
  private static readonly WALK_YIELD_EVERY = 512;

  /**
   * Root enumeration shared by the three root scans (usage accounting, gc,
   * listProfileIds): null when the rootDir cannot be read — each caller maps
   * that to its own best-effort empty answer. The per-scan classification
   * (usage aggregation vs GC keep/active rules vs ID filtering) stays at the
   * call sites.
   */
  private readRootEntries(): fs.Dirent[] | null {
    try {
      return fs.readdirSync(this.rootDir, { withFileTypes: true });
    } catch {
      return null;
    }
  }

  /**
   * Store-wide usage of every saved profile EXCEPT the target
   * (its old tree is freed by the swap). Root entries are classified by
   * name (domain logic, not input validation); symlinked or non-directory
   * entries contribute nothing (prepare() refuses them anyway) and are
   * never followed.
   */
  private async walkSavedProfilesUsage(
    exceptProfileId: string,
  ): Promise<{ bytes: number; inodes: number }> {
    let bytes = 0;
    let inodes = 0;
    const entries = this.readRootEntries();
    if (entries === null) return { bytes, inodes };
    for (const entry of entries) {
      const name = entry.name;
      if (name === ".staging" || name === exceptProfileId) continue;
      if (!PROFILE_ID_RE.test(name)) continue;
      const full = path.join(this.rootDir, name);
      let stat: fs.Stats | null;
      try {
        stat = lstatOrNull(full);
      } catch {
        continue;
      }
      if (stat === null || stat.isSymbolicLink() || !stat.isDirectory()) continue;
      const usage = await this.walkUsage(full);
      bytes += usage.bytes;
      inodes += usage.inodes;
    }
    return { bytes, inodes };
  }

  /**
   * Opportunistic reclamation of orphaned staging entries older than the
   * configured TTL that no live session owns. Called at the top of
   * prepare() and commit() (cheap: top-level readdir + one lstat per entry)
   * so crash leftovers cannot accumulate between Hub-driven gc runs. Never
   * throws; live sessions are never reclaimed (see sweepStaging).
   */
  reclaimStaleStaging(): void {
    const ttlMs = this.quotas.stagingTtlMs;
    if (ttlMs <= 0) return;
    this.sweepStaging(this.liveStagingSessions, ttlMs);
  }

  /**
   * Best-effort removal of one session's staging dir (session close without
   * commit). Never throws on IO failure — only an invalid id shape throws.
   */
  discardStaging(sessionId: string): void {
    assertSessionId(sessionId);
    this.liveStagingSessions.delete(sessionId);
    try {
      fs.rmSync(path.join(this.stagingRoot, sessionId), { recursive: true, force: true });
    } catch {
      this.log({ event: "profile.staging_discard_failed", sessionId });
    }
  }

  /**
   * Best-effort removal of entries inside <rootDir>/.staging (the dir itself
   * is kept), regardless of age. Used at navigator startup (crash leftovers)
   * and by gc. Entries whose name is in exceptSessionIds are SKIPPED — those
   * are live (or in-flight) sessions whose user-data dir must not be deleted
   * out from under them; the caller's list is authoritative (session-service
   * registers an open in inFlightOpens BEFORE prepare). Never throws on IO
   * failure. Interrupted-commit temp entries are recovered BEFORE anything
   * is wiped (see recoverInterruptedCommits) — a plain wipe would delete the
   * only saved bytes left by a crash between the commit renames.
   */
  wipeStaging(exceptSessionIds: readonly string[] = []): void {
    this.sweepStaging(new Set(exceptSessionIds), null);
  }

  /**
   * The shared staging sweep behind wipeStaging (no age filter) and
   * reclaimStaleStaging (TTL filter). Recovery of interrupted commits runs
   * first (unless a commit swap is in flight — see commitInFlight); entries
   * in `except` or kept by recovery are skipped; with maxAgeMs set, only
   * entries whose mtime is older than the TTL are reclaimed (live sessions
   * are excluded via `except`, never via age). Best-effort per entry; never
   * throws.
   */
  private sweepStaging(except: ReadonlySet<string>, maxAgeMs: number | null): void {
    let names: string[];
    try {
      names = fs.readdirSync(this.stagingRoot);
    } catch {
      return;
    }
    // Recovery answers the entry names that must NOT be wiped (failed
    // recoveries keep the only saved bytes). While a commit swap is in
    // flight the store LOOKS interrupted — recovery and temp-entry removal
    // are skipped entirely so a sweep can never race the in-flight swap.
    const keep = this.commitInFlight ? new Set<string>() : this.recoverInterruptedCommits(names);
    const now = Date.now();
    for (const name of names) {
      if (except.has(name) || keep.has(name)) continue;
      if (this.commitInFlight && COMMIT_TEMP_RE.test(name)) continue;
      if (maxAgeMs !== null) {
        let stat: fs.Stats | null;
        try {
          stat = lstatOrNull(path.join(this.stagingRoot, name));
        } catch {
          continue;
        }
        if (stat === null) continue;
        if (now - stat.mtimeMs <= maxAgeMs) continue;
      }
      try {
        fs.rmSync(path.join(this.stagingRoot, name), { recursive: true, force: true });
        if (maxAgeMs !== null) {
          this.log({ event: "profile.staging_reclaimed", entry: name, reason: "stale_ttl" });
        }
      } catch {
        this.log({ event: "profile.staging_wipe_failed", entry: name });
      }
    }
  }

  /**
   * Crash recovery for interrupted commits, run at the top of the staging
   * sweep. commit() swaps the saved profile with two renames (old profile
   * aside to `.old-<id>-<hex>`, new one in from `.new-<id>-<hex>`); a crash
   * between them leaves NO <rootDir>/<profileId> but valid temp dirs under
   * .staging. Grouped per profile id:
   *
   * - <rootDir>/<profileId> EXISTS: the swap completed; the temp entries are
   *   stale leftovers — removed by the normal wipe.
   * - ABSENT: recover the best valid saved state — prefer a completed .new-*
   *   candidate, then .old-*; a candidate qualifies when it is a real
   *   directory (not a symlink), its meta.json passes readMeta, and it holds
   *   a real profile/ dir. The chosen candidate is renamed into place (mode
   *   re-asserted 0700 like commit does).
   * - NO candidate qualifies: fail EXPLICITLY — the best remaining candidate
   *   is still renamed into place so prepare() answers profile_unrestorable
   *   instead of silently fresh-creating. The only saved bytes are never
   *   deleted without a recovery attempt: when even that rename fails, the
   *   temp entries are KEPT (returned in the skip set).
   *
   * Revoked profile ids are never recovered — their temp entries are wiped
   * with the rest, matching the revoke intent. Best-effort per entry:
   * failures are logged (metadata only) and never throw. Returns the entry
   * names the wipe must skip.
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
    const entries = this.readRootEntries();
    if (entries === null) return { removedProfiles };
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
   * Revoke one saved profile (Hub-driven cascade /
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
    const entries = this.readRootEntries();
    if (entries === null) return [];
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
   * cannot be swapped between check and read. The read is bounded to
   * st.size + 1 bytes. Refusals go through rejectPrepare (the crash-recovery
   * path passes no id context and classifies candidates silently).
   */
  private readMeta(profileDir: string, profileId?: string, sessionId?: string): ProfileMetaDto {
    const raw = this.readMetaFile(path.join(profileDir, "meta.json"), profileId, sessionId);
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(raw);
    } catch {
      this.rejectPrepare(profileId, sessionId, "meta_corrupt_json", "profile meta corrupt");
    }
    const parsed = ProfileMetaDto.validate(parsedJson);
    if (!parsed.ok) {
      // Metadata only: the first issue's field path, never the value.
      this.rejectPrepare(
        profileId,
        sessionId,
        "meta_invalid_shape",
        "profile meta corrupt",
        parsed.issues[0]?.path,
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
      this.rejectPrepare(profileId, sessionId, "meta_unreadable_open", "profile meta unreadable");
    }
    try {
      const st = fs.fstatSync(fd);
      if (!st.isFile() || st.size > MAX_META_BYTES) {
        this.rejectPrepare(profileId, sessionId, "meta_unreadable_stat", "profile meta unreadable");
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
        this.rejectPrepare(profileId, sessionId, "meta_unreadable_read", "profile meta unreadable");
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
   * Iterative lstat walk of a tree. Throws ProfileStoreError(message,
   * "profile_unrestorable") on the FIRST unsafe entry found — at any depth,
   * including the root itself — carrying the entry's path relative to the
   * walked root in `entry` (metadata only, for the structured log event). An
   * entry is unsafe when it is:
   *   - a symlink (a planted link must never be followed by a later copy);
   *   - NOT a regular file or directory (FIFO, socket, device, … — a special
   *     file can hang cpSync or fail raw fs with an unstructured error);
   *   - a regular file with link count > 1 (a hardlink — hardlinks look like
   *     regular files and are copied, silently persisting host content).
   * Raw fs errors propagate to the caller, which maps them to its own error.
   * readdirSync(withFileTypes) supplies the names; the lstat per entry is the
   * authoritative type check (dirent types can be DT_UNKNOWN on some
   * filesystems).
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
