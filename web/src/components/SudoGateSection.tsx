import { type ReactElement, useEffect, useMemo, useState } from "react";
import {
  ApiError,
  apiErrorStatus,
  fetchExecdLatest,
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
  DEFAULT_EXECD_VERSION_ALLOWED,
  type ExclaveRecord,
  type ExclaveSudoState,
  type ExecdLatestResponse,
  isExclaveSudoState,
  LEGACY_SUDO,
  type SudoPolicy,
  type SudoRevokeResponse,
} from "../shared/types";
import { Button, IconButton } from "./Button";
import { ConfirmDialog } from "./ConfirmDialog";
import { SelectWrap } from "./SelectWrap";
import { SudoHostSetup } from "./SudoHostSetup";
import {
  AUTO_APPROVE_CAPTION,
  execdStatus,
  missingElevationReasons,
  NO_EXECD_CAPTION,
  NON_LINUX_CAPTION,
  postureBadge,
  REVOKED_CAPTION,
  setupCommand,
} from "./sudo-format";

// --- copy -------------------------------------------------------------------------

const UPDATE_FALLBACK = "Couldn't update the sudo gate.";
const POLICY_FALLBACK = "Couldn't update the sudo policy.";
const REVOKE_FALLBACK = "Couldn't revoke sudo.";
/**
 * Unreachable in practice — the refresh action swallows its failures (see
 * below) — but `ActionOptions` requires a fallback.
 */
const REFRESH_FALLBACK = "Couldn't refresh the posture.";
const GONE_MESSAGE = "This exclave no longer exists.";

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
    patch: { enabled?: boolean; policy?: SudoPolicy },
  ): Promise<ExclaveRecord>;
  revokeExclaveSudo(id: string, killInFlight?: boolean): Promise<SudoRevokeResponse>;
  /** The latest public `execd-v*` release (admin); `null`-able failure. */
  fetchLatest(): Promise<ExecdLatestResponse>;
}

// --- the view -----------------------------------------------------------------------------

/**
 * The sudo gate section: posture badge, the allow-sudo switch, Revoke & Kill,
 * and the one-command host setup (secret-free — the installer mints its own
 * download token over mTLS on the host).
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

  /**
   * Best-effort: the REST fallback can fail (network/500) and the failure is
   * swallowed here on purpose — the badge keeps the last posture it had, and
   * the rejection must never surface unhandled. `singleFlight` takes over the
   * old busy ref: a click while a refresh is still out returns null and
   * changes nothing.
   */
  const refresh = useAction(
    async () => {
      try {
        await deps.refresh();
      } catch {
        // Best-effort, see above.
      }
      return true;
    },
    { fallback: REFRESH_FALLBACK, singleFlight: true },
  );

  const handleRefresh = () => {
    void refresh.run();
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
    { fallback: UPDATE_FALLBACK, singleFlight: true },
  );

  // --- policy selector (0.10.0 PR 4) -----------------------------------------------------

  /**
   * The gate policy: `always` mints grants synchronously behind the posture
   * gate; `approve` routes every request through the unified approval queue
   * (a human decides in /approvals). `lease` is admitted by the wire but
   * stays `policy_not_supported` server-side, so the option renders disabled
   * and is never sent.
   */
  const policy = useAction(
    async (id: string, next: SudoPolicy) => {
      try {
        return await deps.updateExclaveSudo(id, { policy: next });
      } catch (cause) {
        throw flagGone(cause);
      }
    },
    { fallback: POLICY_FALLBACK, singleFlight: true },
  );

  const policyDisabled = revoked || gone || policy.pending || toggle.pending;

  const handlePolicyChange = (next: string) => {
    if (next !== "always" && next !== "approve") return;
    if (next === sudo.policy) return;
    void policy.run(exclave.id, next).then((result) => {
      // null: the request failed (the error shows inline) or singleFlight
      // refused an overlapping run. Per-field patch, like the toggle (H29).
      if (!result) return;
      deps.patchSudo(exclave.id, { policy: next });
    });
  };

  const policyCaption =
    sudo.policy === "approve"
      ? "Every request waits for a human decision in the Approvals queue."
      : sudo.policy === "lease"
        ? "Lease is not supported in this release."
        : "Grants are minted synchronously behind the posture gate.";

  // --- revoke & kill ---------------------------------------------------------------------

  const [revokeOpen, setRevokeOpen] = useState(false);
  const [revokeNotice, setRevokeNotice] = useState<string | null>(null);

  const revoke = useAction(
    async (id: string) => {
      try {
        return await deps.revokeExclaveSudo(id, true);
      } catch (cause) {
        throw flagGone(cause);
      }
    },
    { fallback: REVOKE_FALLBACK, singleFlight: true },
  );

  const openRevoke = () => {
    revoke.reset();
    setRevokeNotice(null);
    setRevokeOpen(true);
  };

  const confirmRevoke = () => {
    void revoke.run(exclave.id).then((result) => {
      // An error keeps the dialog open with the server's wording; a run
      // refused by singleFlight reads null too and changes nothing.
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

  // Bootstrap (docs/design/sudo-gate.md): the operator may enable the gate
  // BEFORE muzzle-execd is installed or the posture is elevatable — the
  // installer then mints its download token over mTLS against exactly this
  // enabled flag, and grants stay fail-closed server-side until the posture
  // arrives. Enabling is blocked only where the server would refuse it: a
  // revoked exclave, a non-Linux build target, or an attested non-Linux
  // posture. Fail-closed blocks *enabling* on those, never disabling: an
  // already-enabled exclave must be switchable off even if the executor
  // disappeared in the meantime.
  const execd = posture === null ? "missing" : execdStatus(posture, latest);
  const isLinuxTarget = exclave.target.startsWith("bun-linux-");
  const postureOsBlocked = posture !== null && posture.os !== "linux";
  // Either mutation in flight disables both controls: the gate toggle and the
  // policy select PATCH the same record, and overlapping writes would race
  // (PR 4 review).
  const switchDisabled =
    revoked ||
    (!sudo.enabled && (!isLinuxTarget || postureOsBlocked)) ||
    toggle.pending ||
    policy.pending ||
    gone;

  /**
   * Switching the gate off is a destructive revoke-triple on the server
   * (pending requests revoked + any running command killed), so it gets the
   * same confirmation as Revoke & Kill. Enabling stays one click.
   */
  const [disableOpen, setDisableOpen] = useState(false);

  const runToggle = (next: boolean) => {
    void toggle.run(exclave.id, next).then((result) => {
      // null: the request failed (a close keeps the dialog open with the
      // server's wording) or singleFlight refused an overlapping run.
      if (!result) return;
      // Per-field patch, not the whole `result.sudo`: `ExclaveRecord` carries
      // no revision, so a fresher `exclave.updated` that landed mid-request
      // must not be overwritten by the PATCH response's stale posture fields.
      // The rest of the sudo state arrives through the WS frame. (Deliberate
      // until `revision`/`updatedAt` exist on `ExclaveRecord`.)
      deps.patchSudo(exclave.id, { enabled: next });
      if (!next) setDisableOpen(false);
    });
  };

  const handleToggle = () => {
    if (switchDisabled) return;
    if (sudo.enabled) {
      toggle.reset();
      setDisableOpen(true);
      return;
    }
    runToggle(true);
  };

  const confirmDisable = () => {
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
   * blocks sudo grants; a re-run downloads a current execd automatically) and
   * the soft `update-available` (the installed execd still satisfies the
   * allowed range, so a re-run keeps it — an actual upgrade goes through
   * `--execd-file`). The command is secret-free — the installer mints its own
   * download token over mTLS.
   */
  const updateCommand = setupCommand(posture?.agentUid ?? null);
  const execdNotice =
    posture !== null && posture.os === "linux" && execd === "outdated"
      ? `execd ${posture.executor.version ?? "unknown"} is outside the allowed range ${allowed}. ` +
        `Update: ${updateCommand} — the Hub blocks sudo grants until then. ` +
        "Offline: use --execd-file <path> --execd-sha256 <sha256>."
      : execd === "update-available"
        ? `execd ${latest} is available; the installed ${posture?.executor.version ?? "unknown"} still satisfies the allowed range ${allowed}, so re-running the installer keeps it. ` +
          `To upgrade, download the release binary and run: ${updateCommand} --execd-file <path> --execd-sha256 <sha256>.`
        : null;
  const switchCaption = revoked
    ? REVOKED_CAPTION
    : !isLinuxTarget || postureOsBlocked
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
            loading={refresh.pending}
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

      <div className="sudo-row">
        <div className="field">
          <label className="field__label" htmlFor="sudo-policy">
            Policy
          </label>
          <SelectWrap
            id="sudo-policy"
            value={sudo.policy}
            disabled={policyDisabled}
            onChange={(event) => handlePolicyChange(event.target.value)}
          >
            <option value="always">Always allow (auto-approve)</option>
            <option value="approve">Require approval</option>
            <option value="lease" disabled>
              Lease (not supported)
            </option>
          </SelectWrap>
          <span className="field__hint">{policyCaption}</span>
        </div>
      </div>

      {policy.error !== null ? (
        <div className="form-error" role="alert">
          <Icon name="alert" size={16} />
          <span>{policy.error}</span>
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

      {toggle.error !== null ? (
        <div className="form-error" role="alert">
          <Icon name="alert" size={16} />
          <span>{toggle.error}</span>
        </div>
      ) : null}

      {showHostSetup ? (
        <SudoHostSetup
          key={exclave.id}
          posture={posture}
          defaultOpen={!elevatable || execd === "outdated"}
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
      fetchLatest: fetchExecdLatest,
    }),
    [live.patchSudo, live.isLive, live.resync, exclave.id],
  );
  // Keyed by id: switching exclaves under one dialog emits a fresh component
  // tree, so notices/errors from the previous gate cannot bleed over.
  return <SudoGateSectionView key={exclave.id} exclave={exclave} deps={deps} />;
}
