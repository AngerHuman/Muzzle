import {
  EXECD_UNIT_PATH,
  execdSystemdUnit,
  executorJsonExample,
  sudoPolicyJsonExample,
} from "@muzzle/protocol/daemon-unit";
import { type ReactElement, useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  apiErrorStatus,
  fetchSudoSigningKeys,
  listExclaves,
  revokeExclaveSudo,
  updateExclaveSudo,
} from "../api";
import { formatRelative } from "../format";
import { useAction } from "../hooks/useAction";
import { Icon } from "../icons";
import { useAdminLive } from "../shared/admin-live";
import {
  canPostureElevate,
  type ExclavePosture,
  type ExclaveRecord,
  type ExclaveSudoState,
  isExclaveSudoState,
  LEGACY_SUDO,
  SUDO_MAX_ALLOWED_BIN_LENGTH,
  SUDO_MAX_ALLOWED_BINS,
  type SudoRevokeResponse,
  type SudoSigningKeysResponse,
} from "../shared/types";
import { Button, IconButton } from "./Button";
import { ConfirmDialog } from "./ConfirmDialog";

// --- copy -------------------------------------------------------------------------

const AUTO_APPROVE_CAPTION =
  "Auto-approve (always): every call is signed by Hub, audited in Logs, and capped by /etc/muzzle/sudo-policy.json on the host.";
const NON_LINUX_CAPTION = "Sudo gate v1 supports Linux hosts with systemd only.";
const NO_EXECD_CAPTION = "Install and start muzzle-execd on a Linux host to enable sudo.";
const REVOKED_CAPTION = "This exclave is revoked and cannot run sudo commands.";

const UPDATE_FALLBACK = "Couldn't update the sudo gate.";
const REVOKE_FALLBACK = "Couldn't revoke sudo.";
const GONE_MESSAGE = "This exclave no longer exists.";

const GRANT_KEYS_PLACEHOLDER =
  "# Could not load Hub signing keys — use GET /api/sudo/signing-keys.";
const INSTALL_COMMAND =
  "sudo install -m 0755 muzzle-execd /usr/local/sbin/ && sudo systemctl enable --now muzzle-execd";
const RELOAD_HINT = "After editing grant-keys.json: sudo systemctl reload muzzle-execd";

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
  updateExclaveSudo(
    id: string,
    patch: { enabled?: boolean; allowedBins?: string[] },
  ): Promise<ExclaveRecord>;
  revokeExclaveSudo(id: string, killInFlight?: boolean): Promise<SudoRevokeResponse>;
  fetchSudoSigningKeys(): Promise<SudoSigningKeysResponse>;
}

// --- pure helpers ---------------------------------------------------------------------

/** Splits the raw bins text into the canonical array: trim, drop empties, dedupe in order. */
function parseBins(raw: string): string[] {
  const seen = new Set<string>();
  for (const part of raw.split(/[\n,]/)) {
    const entry = part.trim();
    if (entry !== "") seen.add(entry);
  }
  return [...seen];
}

/** The server caps, checked before the request so an over-cap list never flies. */
function validateBins(parsed: string[]): string | null {
  if (parsed.length > SUDO_MAX_ALLOWED_BINS) return `At most ${SUDO_MAX_ALLOWED_BINS} entries.`;
  if (parsed.some((entry) => entry.length > SUDO_MAX_ALLOWED_BIN_LENGTH))
    return `Each entry must be at most ${SUDO_MAX_ALLOWED_BIN_LENGTH} characters.`;
  return null;
}

/** The badge the posture earns, and the tone that backs it. */
interface PostureBadge {
  tone: "active" | "warn" | "offline" | "revoked";
  label: string;
}

function postureBadge(sudo: ExclaveSudoState, revoked: boolean): PostureBadge {
  if (revoked) return { tone: "revoked", label: "Revoked" };
  const posture = sudo.posture;
  if (!posture) return { tone: "offline", label: "No posture reported (legacy binary)" };
  if (posture.os === "darwin") return { tone: "offline", label: "macOS · unsupported in v1" };
  if (posture.os === "win32") return { tone: "offline", label: "Windows · unsupported in v1" };
  if (!posture.executor.available) return { tone: "warn", label: "Linux · no executor detected" };
  if (!canPostureElevate(posture)) return { tone: "warn", label: "Linux · executor not ready" };
  return { tone: "active", label: "Linux · muzzle-execd" };
}

/** What `canPostureElevate` still misses — the "executor not ready" reason list. */
function missingElevationReasons(posture: ExclavePosture): string[] {
  const missing: string[] = [];
  if (posture.executor.hostId === null) missing.push("host identity");
  if (posture.executor.policyHash === null) missing.push("sudo-policy.json");
  if (posture.executor.pinnedGrantKids.length === 0) missing.push("no pinned signing keys");
  if (posture.executor.callerUid === null || posture.executor.callerUid <= 0)
    missing.push("non-root caller uid");
  return missing;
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

// --- host setup snippets -----------------------------------------------------------------

/** One host-config snippet: path label, monospace content, copy button with feedback. */
function Snippet({ path, content }: { path: string; content: string }): ReactElement {
  const [copyState, setCopyState] = useState<"idle" | "copied" | "failed">("idle");
  const timerRef = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    },
    [],
  );

  const handleCopy = () => {
    void copyToClipboard(content).then((ok) => {
      setCopyState(ok ? "copied" : "failed");
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      timerRef.current = window.setTimeout(() => {
        timerRef.current = null;
        setCopyState("idle");
      }, 2_000);
    });
  };

  return (
    <div className="sudo-snippet">
      <div className="sudo-snippet__path">{path}</div>
      <pre>{content}</pre>
      <Button size="small" variant="ghost" onClick={handleCopy}>
        {copyState === "copied"
          ? "Copied"
          : copyState === "failed"
            ? "Copy failed — select manually"
            : "Copy"}
      </Button>
    </div>
  );
}

interface HostSetupProps {
  exclaveId: string;
  posture: ExclavePosture | null;
  /** True when the posture already passes the elevation gate. */
  elevatable: boolean;
  fetchKeys: () => Promise<SudoSigningKeysResponse>;
}

/**
 * The collapsible `muzzle-execd` installation block. Open by default exactly
 * when the posture cannot elevate yet (the operator is here because something
 * is missing); closed when the executor is ready, so the healthy path stays
 * quiet. A failed key fetch degrades to a placeholder inside the snippet —
 * never a page-level error.
 */
function HostSetupBlock({
  exclaveId,
  posture,
  elevatable,
  fetchKeys,
}: HostSetupProps): ReactElement {
  const [open, setOpen] = useState(!elevatable);
  const [keys, setKeys] = useState<SudoSigningKeysResponse | null>(null);
  const [keysState, setKeysState] = useState<"loading" | "ready" | "error">("loading");

  // The keys are fetched once per mount. The view keys this block by exclave
  // id, so switching exclaves remounts it and re-runs this effect — the effect
  // itself depends only on the (stable) fetch function.
  useEffect(() => {
    let alive = true;
    setKeysState("loading");
    fetchKeys().then(
      (response) => {
        if (!alive) return;
        setKeys(response);
        setKeysState("ready");
      },
      () => {
        if (alive) setKeysState("error");
      },
    );
    return () => {
      alive = false;
    };
  }, [fetchKeys]);

  // The mismatch that saves hours at install time: the executor pins a set of
  // kids and the Hub's active one is not in it.
  const pinnedKidMismatch =
    keys !== null &&
    posture !== null &&
    posture.executor.pinnedGrantKids.length > 0 &&
    !posture.executor.pinnedGrantKids.includes(keys.active.kid);

  // A stale pin is silent on the host: every grant is refused until the key
  // file is fixed. Never leave that warning inside a collapsed disclosure.
  useEffect(() => {
    if (pinnedKidMismatch) setOpen(true);
  }, [pinnedKidMismatch]);

  return (
    <>
      <button
        type="button"
        className="sudo-setup-toggle"
        aria-expanded={open}
        aria-controls="sudo-host-setup"
        onClick={() => setOpen(!open)}
      >
        Host setup (Linux / systemd)
      </button>
      {open ? (
        <div className="sudo-setup" id="sudo-host-setup">
          {keys !== null && pinnedKidMismatch ? (
            <div className="callout callout--warn" role="status">
              <Icon name="alert" size={16} />
              <p>
                {`Host executor does not pin the Hub's active signing key (${keys.active.kid}). Update /etc/muzzle/grant-keys.json and run sudo systemctl reload muzzle-execd.`}
              </p>
            </div>
          ) : null}

          <Snippet path={EXECD_UNIT_PATH} content={execdSystemdUnit()} />

          <Snippet
            path="/etc/muzzle/grant-keys.json"
            content={keysState === "ready" && keys ? keys.grantKeysJson : GRANT_KEYS_PLACEHOLDER}
          />
          <p className="field__hint">{RELOAD_HINT}</p>

          <Snippet
            path="/etc/muzzle/executor.json"
            content={executorJsonExample({
              hostId: posture?.executor.hostId ?? undefined,
              allowedUids: posture?.executor.callerUid ? [posture.executor.callerUid] : undefined,
            })}
          />

          <span className="field__hint">
            {`Replace ex_a1b2c3d4 with this exclave's id (${exclaveId}).`}
          </span>
          <Snippet path="/etc/muzzle/sudo-policy.json" content={sudoPolicyJsonExample()} />

          <Snippet path="Install" content={INSTALL_COMMAND} />
        </div>
      ) : null}
    </>
  );
}

// --- the view -----------------------------------------------------------------------------

/**
 * The sudo gate section: posture badge, the allow-sudo switch, the allowed
 * binaries allowlist, Revoke & Kill, and the host setup snippets.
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

  // --- allowed binaries -----------------------------------------------------------------

  const [binsDraft, setBinsDraft] = useState(() =>
    sudo.allowedBinsCorrupt ? "" : sudo.allowedBins.join(", "),
  );
  const [binsValidation, setBinsValidation] = useState<string | null>(null);
  const [binsSaved, setBinsSaved] = useState(false);
  const binsFocusedRef = useRef(false);
  /** JSON of the canonical array the draft was last synced to (H19). */
  const lastSyncedRef = useRef(JSON.stringify(sudo.allowedBins));
  const savedTimerRef = useRef<number | null>(null);
  const binsBusy = useRef(false);

  const bins = useAction(
    async (id: string, parsedBins: string[]) => {
      try {
        return await deps.updateExclaveSudo(id, { allowedBins: parsedBins });
      } catch (cause) {
        throw flagGone(cause);
      }
    },
    { fallback: UPDATE_FALLBACK },
  );

  // H19: server truth may only overwrite the draft while the operator is not
  // typing in it. A focused input keeps its text; the blur handler saves it.
  useEffect(() => {
    if (binsFocusedRef.current) return;
    setBinsDraft(sudo.allowedBinsCorrupt ? "" : sudo.allowedBins.join(", "));
    lastSyncedRef.current = JSON.stringify(sudo.allowedBins);
  }, [sudo.allowedBins, sudo.allowedBinsCorrupt]);

  useEffect(
    () => () => {
      if (savedTimerRef.current !== null) window.clearTimeout(savedTimerRef.current);
    },
    [],
  );

  const flashSaved = () => {
    setBinsSaved(true);
    if (savedTimerRef.current !== null) window.clearTimeout(savedTimerRef.current);
    savedTimerRef.current = window.setTimeout(() => {
      savedTimerRef.current = null;
      setBinsSaved(false);
    }, 2_000);
  };

  const saveBins = () => {
    const parsedBins = parseBins(binsDraft);
    const validationError = validateBins(parsedBins);
    if (validationError !== null) {
      setBinsValidation(validationError);
      return;
    }
    if (binsBusy.current) return;
    binsBusy.current = true;
    toggle.reset();
    void bins.run(exclave.id, parsedBins).then((result) => {
      binsBusy.current = false;
      // A failure keeps the draft and lastSynced as they are: the operator
      // can correct the text and retry without retyping from scratch.
      if (!result) return;
      // Per-field patch, not the whole `result.sudo`: `ExclaveRecord` carries
      // no revision, so a fresher `exclave.updated` that landed mid-request
      // must not be overwritten by the PATCH response's stale posture fields.
      // The rest of the sudo state arrives through the WS frame. (Deliberate
      // until `revision`/`updatedAt` exist on `ExclaveRecord`.)
      deps.patchSudo(exclave.id, { allowedBins: parsedBins, allowedBinsCorrupt: false });
      lastSyncedRef.current = JSON.stringify(parsedBins);
      setBinsValidation(null);
      flashSaved();
    });
  };

  const handleBinsBlur = () => {
    binsFocusedRef.current = false;
    if (binsBusy.current) return;
    if (JSON.stringify(parseBins(binsDraft)) === lastSyncedRef.current) return;
    saveBins();
  };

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
  // disappeared in the meantime.
  const switchDisabled = revoked || (!sudo.enabled && !elevatable) || toggle.pending || gone;
  const toggleBusy = useRef(false);

  /**
   * Switching the gate off is a destructive revoke-triple on the server
   * (pending requests revoked + any running command killed), so it gets the
   * same confirmation as Revoke & Kill. Enabling stays one click.
   */
  const [disableOpen, setDisableOpen] = useState(false);

  const runToggle = (next: boolean) => {
    toggleBusy.current = true;
    bins.reset();
    setBinsValidation(null);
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

  const badge = postureBadge(sudo, revoked);
  const missing =
    posture !== null && posture.os === "linux" && posture.executor.available && !elevatable
      ? missingElevationReasons(posture)
      : [];
  const metaLine =
    posture === null
      ? null
      : [
          `host=${posture.executor.hostId ?? "unknown"}`,
          `uid=${posture.executor.callerUid ?? "unknown"}`,
          `policy=${posture.executor.policyHash ? posture.executor.policyHash.slice(0, 8) : "—"}`,
          `kids=${posture.executor.pinnedGrantKids.length}`,
        ].join(" · ");
  const metaTitle = posture?.executor.policyHash
    ? `policy=${posture.executor.policyHash}`
    : undefined;
  const switchCaption = revoked
    ? REVOKED_CAPTION
    : posture !== null && (posture.os === "darwin" || posture.os === "win32")
      ? NON_LINUX_CAPTION
      : elevatable
        ? AUTO_APPROVE_CAPTION
        : NO_EXECD_CAPTION;

  // A degraded posture must not hide the list: with the gate enabled (or the
  // stored list corrupt) the operator still has to see and repair it. Saving
  // works the same either way; only *enabling* the gate needs `elevatable`.
  const showBins = (elevatable || sudo.enabled || sudo.allowedBinsCorrupt === true) && !revoked;
  const showRevoke = sudo.enabled && !revoked;
  const showHostSetup = !revoked && posture?.os !== "darwin" && posture?.os !== "win32";

  const parsedDraft = parseBins(binsDraft);
  const binsDirty = JSON.stringify(parsedDraft) !== lastSyncedRef.current;
  // A corrupt list must stay saveable even when the draft equals the stored
  // (empty) array: saving an empty list is the repair.
  const saveBinsEnabled = (sudo.allowedBinsCorrupt === true || binsDirty) && !bins.pending && !gone;

  const sharedError = binsValidation ?? toggle.error ?? bins.error;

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

      {metaLine !== null ? (
        <div className="sudo-meta" title={metaTitle}>
          {metaLine}
        </div>
      ) : null}
      {missing.length > 0 ? <div className="sudo-meta">Missing: {missing.join(" · ")}</div> : null}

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

      {showBins ? (
        <div className="field sudo-field">
          <label className="field__label" htmlFor="sudo-allowed-bins">
            Allowed binaries
          </label>
          <div className="sudo-row">
            <input
              id="sudo-allowed-bins"
              className="input input--mono"
              value={binsDraft}
              onChange={(event) => {
                setBinsDraft(event.target.value);
                if (binsValidation !== null) setBinsValidation(null);
              }}
              onFocus={() => {
                binsFocusedRef.current = true;
              }}
              onBlur={handleBinsBlur}
              onKeyDown={(event) => {
                if (event.key === "Enter") {
                  event.preventDefault();
                  saveBins();
                }
              }}
              placeholder="uname, systemctl"
              autoComplete="off"
              spellCheck={false}
              disabled={gone}
            />
            <Button
              variant="ghost"
              onClick={saveBins}
              disabled={!saveBinsEnabled}
              loading={bins.pending}
            >
              Save
            </Button>
            {binsSaved ? (
              <span className="sudo-notice" role="status">
                Saved
              </span>
            ) : null}
          </div>
          <span className="field__hint">
            Comma-separated bare binary names, or * for all (max {SUDO_MAX_ALLOWED_BINS}).
          </span>
          {sudo.allowedBinsCorrupt ? (
            <div className="callout callout--warn">
              <Icon name="alert" size={16} />
              <p>
                Stored allowed binaries list is corrupt. All sudo requests are denied until you save
                a new list.
              </p>
            </div>
          ) : parsedDraft.length === 0 ? (
            <span className="field__hint">Empty = deny all.</span>
          ) : parsedDraft.includes("*") ? (
            <span className="field__hint">
              Allow all binaries (still capped by host sudo-policy.json).
            </span>
          ) : null}
        </div>
      ) : null}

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

      {sharedError !== null ? (
        <div className="form-error" role="alert">
          <Icon name="alert" size={16} />
          <span>{sharedError}</span>
        </div>
      ) : null}

      {showHostSetup ? (
        <HostSetupBlock
          key={exclave.id}
          exclaveId={exclave.id}
          posture={posture}
          elevatable={elevatable}
          fetchKeys={deps.fetchSudoSigningKeys}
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
      fetchSudoSigningKeys,
    }),
    [live.patchSudo, live.isLive, live.resync, exclave.id],
  );
  // Keyed by id: switching exclaves under one dialog emits a fresh component
  // tree, so notices/errors/drafts from the previous gate cannot bleed over.
  return <SudoGateSectionView key={exclave.id} exclave={exclave} deps={deps} />;
}
