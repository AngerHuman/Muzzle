import { type ReactElement, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  apiErrorStatus,
  fetchExecdLatest,
  listExclaves,
  mintExecdDownloadToken,
  revokeExclaveSudo,
  updateExclaveSudo,
} from "../api";
import { formatRelative } from "../format";
import { useAction } from "../hooks/useAction";
import { Icon } from "../icons";
import { useAdminLive } from "../shared/admin-live";
import {
  canPostureElevate,
  compareSemVer,
  DEFAULT_EXECD_VERSION_ALLOWED,
  type ExclavePosture,
  type ExclaveRecord,
  type ExclaveSudoState,
  type ExecdDownloadTokenResponse,
  type ExecdLatestResponse,
  execdVersionSatisfies,
  isExclaveSudoState,
  LEGACY_SUDO,
  parseSemVer,
  type SudoRevokeResponse,
} from "../shared/types";
import { Button, IconButton } from "./Button";
import { ConfirmDialog } from "./ConfirmDialog";

// --- copy -------------------------------------------------------------------------

const AUTO_APPROVE_CAPTION =
  "Auto-approve (always): every call is signed by the Hub, audited in Logs, and run as root by the host's muzzle-execd under systemd limits.";
const NON_LINUX_CAPTION = "Sudo gate v2 supports Linux hosts with systemd only.";
const NO_EXECD_CAPTION = "Run the one-line host setup below to install muzzle-execd.";
const REVOKED_CAPTION = "This exclave is revoked and cannot run sudo commands.";

const UPDATE_FALLBACK = "Couldn't update the sudo gate.";
const REVOKE_FALLBACK = "Couldn't revoke sudo.";
const GONE_MESSAGE = "This exclave no longer exists.";
const MINT_FALLBACK = "Couldn't mint a download token.";

/**
 * The download token's lifetime, mirrored from the server
 * (`EXECD_DOWNLOAD_TOKEN_TTL_MS`): 10 minutes, each artifact half single-use.
 * The setup block
 * re-mints when it renders and when the command is copied, and re-arms at
 * expiry, so a token left on screen is never shown dead.
 */
const EXECD_TOKEN_TTL_MS = 10 * 60 * 1000;

// --- deps ---------------------------------------------------------------------------

/**
 * Everything the section touches outside its own state. The container wires the
 * real `AdminLive` + REST functions; the tests pass fakes, which is why the
 * view takes them as props instead of reaching for the provider itself.
 */
export interface SudoGateSectionDeps {
  /** Narrow functional sudo update (H29), from AdminLive. */
  patchSudo(exclaveId: string, patch: Partial<ExclaveSudoState>): void;
  /** Ask for a fresh posture: live resync, or REST fallback. */
  refresh(): void | Promise<void>;
  updateExclaveSudo(id: string, patch: { enabled?: boolean }): Promise<ExclaveRecord>;
  revokeExclaveSudo(id: string, killInFlight?: boolean): Promise<SudoRevokeResponse>;
  /** Mint an execd download token (executor + shim halves) for a target (admin). */
  mintExecdDownloadToken(target: string): Promise<ExecdDownloadTokenResponse>;
  /** The latest public `execd-v*` release (admin); `null`-able failure. */
  fetchLatest(): Promise<ExecdLatestResponse>;
}

// --- pure helpers ---------------------------------------------------------------------

/** The badge the posture earns, and the tone that backs it. */
interface PostureBadge {
  tone: "active" | "warn" | "offline" | "revoked";
  label: string;
}

/**
 * The execd verdict behind the badge, once the executor is available and
 * elevatable: its own SemVer is checked against the posture's
 * `execdVersionAllowed` (absent = `"*"`) and, softly, against the latest
 * public `execd-v*` release. `outdated` blocks the sudo gate (the Hub
 * refuses with `executor_version_not_allowed`); `update-available` is a soft
 * badge only.
 */
type ExecdStatus = "missing" | "not-ready" | "outdated" | "update-available" | "ok";

function execdStatus(posture: ExclavePosture, latest: string | null): ExecdStatus {
  if (!posture.executor.available) return "missing";
  if (!canPostureElevate(posture)) return "not-ready";
  const version = posture.executor.version;
  const allowed = posture.execdVersionAllowed ?? DEFAULT_EXECD_VERSION_ALLOWED;
  if (version !== null && !execdVersionSatisfies(version, allowed)) return "outdated";
  if (version !== null && latest !== null && parseSemVer(latest) !== null) {
    const order = compareSemVer(latest, version);
    if (order !== null && order > 0) return "update-available";
  }
  return "ok";
}

function postureBadge(
  sudo: ExclaveSudoState,
  revoked: boolean,
  execd: ExecdStatus,
  latest: string | null,
): PostureBadge {
  if (revoked) return { tone: "revoked", label: "Revoked" };
  const posture = sudo.posture;
  if (!posture) return { tone: "offline", label: "No posture reported (legacy binary)" };
  if (posture.os === "darwin") return { tone: "offline", label: "macOS · unsupported in v2" };
  if (posture.os === "win32") return { tone: "offline", label: "Windows · unsupported in v2" };
  const version = posture.executor.version;
  switch (execd) {
    case "missing":
      return { tone: "warn", label: "Linux · no executor detected" };
    case "not-ready":
      return { tone: "warn", label: "Linux · executor not ready" };
    case "outdated": {
      const allowed = posture.execdVersionAllowed ?? DEFAULT_EXECD_VERSION_ALLOWED;
      return {
        tone: "warn",
        label: `Linux · execd outdated (${version ?? "unknown"} not in ${allowed})`,
      };
    }
    case "update-available":
      return { tone: "warn", label: `Linux · update available (execd ${latest})` };
    case "ok":
      return {
        tone: "active",
        label: `Linux · muzzle-execd${version !== null ? ` ${version}` : ""}`,
      };
  }
}

/** What `canPostureElevate` still misses — the "executor not ready" reason list. */
function missingElevationReasons(posture: ExclavePosture): string[] {
  const missing: string[] = [];
  if (posture.executor.hostId === null) missing.push("host identity");
  if (posture.executor.pinnedGrantKids.length === 0) missing.push("no pinned signing keys");
  if (posture.executor.callerUid === null || posture.executor.callerUid <= 0)
    missing.push("non-root caller uid");
  return missing;
}

/**
 * The one-line host activation command: `--sudo-gate` self-installs
 * muzzle-execd and its fd-exec shim as a version-matched pair and registers
 * this exclave in host.json, `--allow-uid` pins the agent user from the
 * posture, and `--token` fetches both halves from the Hub's token-authenticated
 * download endpoints (the daemon fails closed without its shim, so the pair
 * rides on one token). `--token-file` is accepted for hygiene; `--execd-file`
 * + `--shim-file` are the offline fallback.
 */
function setupCommand(agentUid: number | null, token: string | null): string {
  const uid = agentUid !== null ? String(agentUid) : "<uid>";
  const tok = token !== null && token !== "" ? token : "<download-token>";
  return `sudo ./muzzle-mcp --sudo-gate --allow-uid ${uid} --token ${tok}`;
}

/**
 * Clipboard write with the pre-async fallback: a temporary off-screen textarea
 * plus `execCommand("copy")`. Returns whether the text made it.
 */
async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Rejected or unimplemented: fall through to the textarea path.
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    area.style.pointerEvents = "none";
    document.body.appendChild(area);
    area.select();
    const ok = typeof document.execCommand === "function" ? document.execCommand("copy") : false;
    area.remove();
    return ok;
  } catch {
    return false;
  }
}

// --- host setup command -----------------------------------------------------------------

interface HostSetupProps {
  /** Build target of this exclave: the execd binary is downloaded per target. */
  target: string;
  posture: ExclavePosture | null;
  /** Open by default when the operator is here because something is missing. */
  defaultOpen: boolean;
  mintToken: (target: string) => Promise<ExecdDownloadTokenResponse>;
}

/**
 * The collapsible one-command host setup. Open by default exactly when the
 * posture cannot elevate yet (the operator is here because something is
 * missing); closed when the executor is ready, so the healthy path stays
 * quiet. The command carries a freshly minted `--token` (each artifact half
 * single-use); the token is re-minted when the block renders, when it is
 * copied, and when the previous one hits its 10-minute TTL.
 */
function HostSetupBlock({ target, posture, defaultOpen, mintToken }: HostSetupProps): ReactElement {
  const [open, setOpen] = useState(defaultOpen);
  const [token, setToken] = useState<string | null>(null);
  const [mintedAt, setMintedAt] = useState<number | null>(null);
  const [mintError, setMintError] = useState<string | null>(null);
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const copyTimerRef = useRef<number | null>(null);

  const mint = useCallback(async (): Promise<string | null> => {
    try {
      const response = await mintToken(target);
      setToken(response.token);
      setMintedAt(Date.now());
      setMintError(null);
      return response.token;
    } catch (cause) {
      setToken(null);
      setMintedAt(null);
      setMintError(cause instanceof ApiError ? cause.message : MINT_FALLBACK);
      return null;
    }
  }, [mintToken, target]);

  // Mint when the block renders open; re-arm at the TTL so an expired token
  // is replaced while the block sits on screen, never displayed dead.
  useEffect(() => {
    if (!open) return;
    let alive = true;
    let timer: number | null = null;
    const age = mintedAt === null ? Number.POSITIVE_INFINITY : Date.now() - mintedAt;
    const ensure = async (): Promise<void> => {
      const fresh = await mint();
      if (!alive || fresh === null) return;
      timer = window.setTimeout(() => void ensure(), EXECD_TOKEN_TTL_MS);
    };
    if (age >= EXECD_TOKEN_TTL_MS) void ensure();
    else timer = window.setTimeout(() => void ensure(), EXECD_TOKEN_TTL_MS - age);
    return () => {
      alive = false;
      if (timer !== null) window.clearTimeout(timer);
    };
  }, [open, mintedAt, mint]);

  useEffect(
    () => () => {
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
    },
    [],
  );

  const handleCopy = () => {
    // Copying re-mints: each token half is single-use, so the copied command
    // always carries a token whose halves have never been redeemed.
    void mint().then(async (fresh) => {
      const ok = await copyToClipboard(setupCommand(posture?.agentUid ?? null, fresh));
      setCopyState(ok ? "copied" : "failed");
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        setCopyState("idle");
      }, 2_000);
    });
  };

  const command = setupCommand(posture?.agentUid ?? null, token);

  return (
    <>
      <button
        type="button"
        className="sudo-setup-toggle"
        aria-expanded={open}
        aria-controls="sudo-host-setup"
        onClick={() => setOpen(!open)}
      >
        Host setup (Linux)
      </button>
      {open ? (
        <div className="sudo-setup" id="sudo-host-setup">
          <div className="sudo-snippet">
            <div className="sudo-snippet__path">On the host, run</div>
            <pre>{command}</pre>
            <Button size="small" variant="ghost" onClick={handleCopy}>
              {copyState === "copied"
                ? "Copied"
                : copyState === "failed"
                  ? "Copy failed — select manually"
                  : "Copy"}
            </Button>
          </div>
          <span className="field__hint">
            Installs muzzle-execd (plus its fd-exec shim when the executor requires one — legacy
            pre-shim releases install the executor alone) and registers this exclave in host.json.
            The --token is a download token minted by the Hub (valid 10 minutes; each artifact half
            is single-use); copying re-mints a fresh one. --token-file is accepted for hygiene.
            Offline, use --execd-file &lt;path&gt; --shim-file &lt;path&gt; (optionally
            --execd-sha256 / --shim-sha256) instead of --token.
          </span>
          {mintError !== null ? (
            <div className="form-error" role="alert">
              <Icon name="alert" size={16} />
              <span>{mintError}</span>
            </div>
          ) : null}
        </div>
      ) : null}
    </>
  );
}

// --- the view -----------------------------------------------------------------------------

/**
 * The sudo gate section: posture badge, the allow-sudo switch, Revoke & Kill,
 * and the one-command host setup with a minted download token.
 *
 * Pure view — every side effect goes through `deps`, so the tests render this
 * directly with fakes and no provider. All mutations are server-confirmed:
 * nothing is optimistically applied, and `patchSudo` only ever receives the
 * fields the mutation owns (H29) — posture and the rest keep whatever the
 * freshest WS frame said instead of being rolled back by a revision-less
 * PATCH response.
 */
export function SudoGateSectionView({
  exclave,
  deps,
}: {
  exclave: ExclaveRecord;
  deps: SudoGateSectionDeps;
}): ReactElement {
  const sudo = isExclaveSudoState(exclave.sudo) ? exclave.sudo : LEGACY_SUDO;
  const revoked = exclave.status === "revoked";
  const posture = sudo.posture;
  const elevatable = posture !== null && canPostureElevate(posture);

  // --- latest public execd release (soft "update available" badge) -----------------
  const [latest, setLatest] = useState<string | null>(null);
  useEffect(() => {
    let alive = true;
    deps
      .fetchLatest()
      .then((response) => {
        if (alive) setLatest(response.version);
      })
      .catch(() => {
        // No latest known: the soft badge simply does not render; the allowed
        // range check below is unaffected.
      });
    return () => {
      alive = false;
    };
  }, [deps]);
  /**
   * The id of the exclave that answered 404 under the dialog: its controls
   * stop. Keyed by id (not a bare flag) so a different exclave under the same
   * mount starts honest again — the previous row's 404 cannot disable the next.
   */
  const [goneForId, setGoneForId] = useState<string | null>(null);
  const gone = goneForId === exclave.id;

  const flagGone = (cause: unknown): unknown => {
    if (apiErrorStatus(cause) === 404) {
      setGoneForId(exclave.id);
      return new ApiError(GONE_MESSAGE, 404);
    }
    return cause;
  };

  // --- posture refresh -----------------------------------------------------------------

  const [refreshing, setRefreshing] = useState(false);
  const refreshBusy = useRef(false);

  const handleRefresh = () => {
    if (refreshBusy.current) return;
    refreshBusy.current = true;
    setRefreshing(true);
    void Promise.resolve(deps.refresh())
      .catch(() => {
        // The REST fallback can fail (network/500); refresh is best-effort and
        // must never surface as an unhandled rejection.
      })
      .finally(() => {
        refreshBusy.current = false;
        setRefreshing(false);
      });
  };

  // --- allow sudo switch -----------------------------------------------------------------

  const toggle = useAction(
    async (id: string, next: boolean) => {
      try {
        return await deps.updateExclaveSudo(id, { enabled: next });
      } catch (cause) {
        throw flagGone(cause);
      }
    },
    { fallback: UPDATE_FALLBACK },
  );

  // --- revoke & kill ---------------------------------------------------------------------

  const [revokeOpen, setRevokeOpen] = useState(false);
  const [revokeNotice, setRevokeNotice] = useState<string | null>(null);
  const revokeBusy = useRef(false);

  const revoke = useAction(
    async (id: string) => {
      try {
        return await deps.revokeExclaveSudo(id, true);
      } catch (cause) {
        throw flagGone(cause);
      }
    },
    { fallback: REVOKE_FALLBACK },
  );

  const openRevoke = () => {
    revoke.reset();
    setRevokeNotice(null);
    setRevokeOpen(true);
  };

  const confirmRevoke = () => {
    if (revokeBusy.current) return;
    revokeBusy.current = true;
    void revoke.run(exclave.id).then((result) => {
      revokeBusy.current = false;
      // An error keeps the dialog open with the server's wording.
      if (!result) return;
      deps.patchSudo(exclave.id, { enabled: false });
      setRevokeNotice(
        result.pushed
          ? "Sudo revoked and kill signal sent to the exclave."
          : "Sudo revoked on Hub. Exclave is offline — in-flight kill could not be delivered.",
      );
      setRevokeOpen(false);
    });
  };

  // --- toggle handler ---------------------------------------------------------------------

  // Fail-closed blocks *enabling* on a degraded host, never disabling: an
  // already-enabled exclave must be switchable off even if the executor
  // disappeared in the meantime. An `outdated` execd (outside execdVersionAllowed)
  // blocks enabling — the Hub refuses those grants; a soft "update available"
  // does not.
  const execd = posture === null ? "missing" : execdStatus(posture, latest);
  const switchDisabled =
    revoked || (!sudo.enabled && (!elevatable || execd === "outdated")) || toggle.pending || gone;
  const toggleBusy = useRef(false);

  /**
   * Switching the gate off is a destructive revoke-triple on the server
   * (pending requests revoked + any running command killed), so it gets the
   * same confirmation as Revoke & Kill. Enabling stays one click.
   */
  const [disableOpen, setDisableOpen] = useState(false);

  const runToggle = (next: boolean) => {
    toggleBusy.current = true;
    void toggle.run(exclave.id, next).then((result) => {
      toggleBusy.current = false;
      if (!result) return;
      // Per-field patch, not the whole `result.sudo`: `ExclaveRecord` carries
      // no revision, so a fresher `exclave.updated` that landed mid-request
      // must not be overwritten by the PATCH response's stale posture fields.
      // The rest of the sudo state arrives through the WS frame. (Deliberate
      // until `revision`/`updatedAt` exist on `ExclaveRecord`.)
      deps.patchSudo(exclave.id, { enabled: next });
      // A failed close leaves the dialog open with the server's wording.
      if (!next) setDisableOpen(false);
    });
  };

  const handleToggle = () => {
    if (switchDisabled || toggleBusy.current) return;
    if (sudo.enabled) {
      toggle.reset();
      setDisableOpen(true);
      return;
    }
    runToggle(true);
  };

  const confirmDisable = () => {
    if (toggleBusy.current) return;
    runToggle(false);
  };

  // --- derived render data ------------------------------------------------------------------

  const badge = postureBadge(sudo, revoked, execd, latest);
  const missing =
    posture !== null && posture.os === "linux" && posture.executor.available && !elevatable
      ? missingElevationReasons(posture)
      : [];
  const metaLine =
    posture === null
      ? null
      : [
          `host=${posture.executor.hostId ?? "unknown"}`,
          `agentUid=${posture.agentUid ?? "unknown"}`,
          `kids=${posture.executor.pinnedGrantKids.length}`,
        ].join(" · ");
  const allowed = posture?.execdVersionAllowed ?? DEFAULT_EXECD_VERSION_ALLOWED;
  const execdMetaLine =
    posture === null || posture.os !== "linux"
      ? null
      : [
          `execd=${posture.executor.version ?? "unknown"}`,
          `allowed=${allowed}`,
          ...(latest !== null ? [`latest=${latest}`] : []),
        ].join(" · ");
  /**
   * The manual update command for the two version states: `outdated` (the Hub
   * blocks the gate) and the soft `update-available`. The token is minted by
   * the host setup block below; this line shows the command shape including the
   * offline `--execd-file` fallback.
   */
  const updateCommand = setupCommand(posture?.agentUid ?? null, null);
  const execdNotice =
    posture !== null && posture.os === "linux" && execd === "outdated"
      ? `execd ${posture.executor.version ?? "unknown"} is outside the allowed range ${allowed}. ` +
        `Update: ${updateCommand} — the Hub blocks sudo until then. ` +
        "Offline: use --execd-file <path> --execd-sha256 <sha256> instead of --token."
      : execd === "update-available"
        ? `execd ${latest} is available. Update: ${updateCommand}. ` +
          "Offline: use --execd-file <path> --execd-sha256 <sha256> instead of --token."
        : null;
  const switchCaption = revoked
    ? REVOKED_CAPTION
    : posture !== null && (posture.os === "darwin" || posture.os === "win32")
      ? NON_LINUX_CAPTION
      : elevatable
        ? AUTO_APPROVE_CAPTION
        : NO_EXECD_CAPTION;

  const showRevoke = sudo.enabled && !revoked;
  const showHostSetup = !revoked && posture?.os !== "darwin" && posture?.os !== "win32";

  return (
    <section className="sudo-section" aria-labelledby="sudo-gate-heading">
      <div className="dialog-section-label" id="sudo-gate-heading">
        Sudo gate
      </div>
      <div className="sudo-head">
        <span className={`status-pill status-pill--${badge.tone}`}>
          <span className="status-dot" />
          {badge.label}
        </span>
        <span className="sudo-head__actions">
          <span className="sudo-meta" title={sudo.lastPostureAt ?? undefined}>
            {sudo.lastPostureAt
              ? `Posture as of ${formatRelative(sudo.lastPostureAt)}`
              : "Posture never reported"}
          </span>
          <IconButton
            icon="refresh"
            label="Refresh posture"
            loading={refreshing}
            disabled={revoked || gone}
            onClick={handleRefresh}
          />
        </span>
      </div>

      {metaLine !== null ? <div className="sudo-meta">{metaLine}</div> : null}
      {execdMetaLine !== null ? <div className="sudo-meta">{execdMetaLine}</div> : null}
      {missing.length > 0 ? <div className="sudo-meta">Missing: {missing.join(" · ")}</div> : null}
      {execdNotice !== null ? (
        <div className="sudo-meta" role="status">
          {execdNotice}
        </div>
      ) : null}

      <div className="sudo-row">
        <button
          type="button"
          role="switch"
          aria-checked={sudo.enabled}
          aria-labelledby="sudo-gate-toggle-label"
          className={`sudo-switch${sudo.enabled ? " is-on" : ""}`}
          disabled={switchDisabled}
          onClick={handleToggle}
        />
        <div className="field">
          <span className="field__label" id="sudo-gate-toggle-label">
            Allow sudo
          </span>
          <span className="field__hint">{switchCaption}</span>
        </div>
      </div>

      {showRevoke ? (
        <div className="sudo-actions">
          <Button variant="danger" icon="trash" onClick={openRevoke} disabled={gone}>
            Revoke &amp; Kill
          </Button>
        </div>
      ) : null}

      {revokeNotice !== null ? (
        <div className="sudo-notice" role="status">
          {revokeNotice}
        </div>
      ) : null}

      {toggle.error !== null ? (
        <div className="form-error" role="alert">
          <Icon name="alert" size={16} />
          <span>{toggle.error}</span>
        </div>
      ) : null}

      {showHostSetup ? (
        <HostSetupBlock
          key={exclave.id}
          target={exclave.target}
          posture={posture}
          defaultOpen={!elevatable || execd === "outdated"}
          mintToken={deps.mintExecdDownloadToken}
        />
      ) : null}

      <ConfirmDialog
        open={revokeOpen}
        title="Revoke sudo for this exclave?"
        description="The gate closes now: pending requests are revoked and the agent is told to kill in-flight runs. Grants are wiped server-side; you can re-enable sudo later from this dialog."
        confirmLabel="Revoke & Kill"
        pending={revoke.pending}
        error={revoke.error}
        onConfirm={confirmRevoke}
        onClose={() => setRevokeOpen(false)}
      />

      <ConfirmDialog
        open={disableOpen}
        title="Turn off sudo?"
        description="This closes the gate now: pending requests are revoked and any running sudo command is killed. You can enable sudo again later."
        confirmLabel="Turn off sudo"
        pending={toggle.pending}
        error={toggle.error}
        onConfirm={confirmDisable}
        onClose={() => setDisableOpen(false)}
      />
    </section>
  );
}

// --- the container ------------------------------------------------------------------------

/**
 * The production wiring: the live sudo state arrives as a prop from
 * `AdminLiveProvider`, every mutation is a REST call confirmed by the server,
 * and the confirmed projection lands back through the narrow `patchSudo`
 * (H29) so a WS presence frame in between is never rolled back.
 */
export function SudoGateSection({ exclave }: { exclave: ExclaveRecord }): ReactElement {
  const live = useAdminLive();
  const deps = useMemo<SudoGateSectionDeps>(
    () => ({
      patchSudo: live.patchSudo,
      refresh: async () => {
        // Posture is not pushed over WS: resync the snapshot, or fall back to
        // a REST list when the feed cannot deliver one.
        if (live.isLive() && live.resync()) return;
        const rows = await listExclaves();
        const fresh = rows.find((row) => row.id === exclave.id);
        if (fresh && isExclaveSudoState(fresh.sudo)) live.patchSudo(exclave.id, fresh.sudo);
      },
      updateExclaveSudo,
      revokeExclaveSudo,
      mintExecdDownloadToken,
      fetchLatest: fetchExecdLatest,
    }),
    [live.patchSudo, live.isLive, live.resync, exclave.id],
  );
  // Keyed by id: switching exclaves under one dialog emits a fresh component
  // tree, so notices/errors from the previous gate cannot bleed over.
  return <SudoGateSectionView key={exclave.id} exclave={exclave} deps={deps} />;
}
