import { Fragment, type ReactNode } from "react";
import { formatBytes, formatDate, formatRelative, isoOf } from "../format";
import type { SudoRequestRecord, SudoRequestStatus } from "../shared/types";
import { Button } from "./Button";
import { TokenBadge } from "./cells";
import { DialogShell } from "./Ui";

interface Props {
  open: boolean;
  record: SudoRequestRecord | null;
  /** Resolved by the caller: the page owns the exclave list. */
  exclaveName: string;
  onClose: () => void;
  onViewExclaveOps: (exclaveId: string) => void;
}

/**
 * The pill tone per lifecycle status, the same mapping the sudo table uses:
 * approved → ok, pending → warn, denied/revoked → err, expired → offline.
 */
const STATUS_TONES: Record<SudoRequestStatus, "ok" | "warn" | "err" | "offline"> = {
  approved: "ok",
  pending: "warn",
  denied: "err",
  revoked: "err",
  expired: "offline",
};

/**
 * Duration as the console states it: `<1000 ms` in ms, `<60 s` with one
 * decimal, longer in whole minutes plus seconds. `null` is "not reported
 * yet", never a zero.
 */
export function formatSudoDuration(ms: number | null): string {
  if (ms === null) return "—";
  if (ms < 1_000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1_000).toFixed(1)} s`;
  const minutes = Math.floor(ms / 60_000);
  const seconds = Math.floor((ms % 60_000) / 1_000);
  return `${minutes}m ${seconds}s`;
}

/**
 * Byte counts where zero is a real measurement: `0 B` for 0, the null dash
 * for "never reported". `formatBytes(0)` answers `—`, which would read as
 * missing data instead of an empty output.
 */
export function formatSudoBytes(bytes: number | null): string {
  if (bytes === null) return "—";
  if (bytes === 0) return "0 B";
  return formatBytes(bytes);
}

function MetaItem({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="detail-meta__item">
      <span className="detail-meta__label">{label}</span>
      <span className="detail-meta__value">{children}</span>
    </div>
  );
}

/** A timestamp as formatted + ISO tooltip; the raw value is the fallback title. */
function Timestamp({ at }: { at: string }) {
  return (
    <span title={isoOf(at) ?? at}>
      {formatDate(at)} · {formatRelative(at)}
    </span>
  );
}

/**
 * One sudo request as the full audit trail: the execution, the identity that
 * requested it, the grant and integrity hashes, and the outcome once the
 * exclave reported. Read-only — v1 auto-approves, so there is nothing to
 * decide here. Command output is never stored by the gateway; the outcome
 * block shows byte counts and the digest, and says so.
 */
export function SudoRequestDetailDialog({
  open,
  record,
  exclaveName,
  onClose,
  onViewExclaveOps,
}: Props) {
  if (record === null || !open) return null;

  const reported = record.reportedAt !== null;

  return (
    <DialogShell
      open
      eyebrow="Sudo request"
      title={
        <>
          <TokenBadge icon="shield">{record.command}</TokenBadge>{" "}
          <span className={`status-pill status-pill--${STATUS_TONES[record.status]}`}>
            <span className="status-dot" />
            {record.status}
          </span>
        </>
      }
      titleId="sudo-request-detail-title"
      onClose={onClose}
      actions={
        <div className="dialog__actions">
          <Button
            variant="ghost"
            icon="terminal"
            onClick={() => {
              onViewExclaveOps(record.exclaveId);
              onClose();
            }}
          >
            View exclave ops
          </Button>
          <Button variant="primary" onClick={onClose}>
            Close
          </Button>
        </div>
      }
    >
      {/* --- Execution ------------------------------------------------ */}
      <div className="detail-meta">
        <MetaItem label="Command">{record.command}</MetaItem>
        <MetaItem label="Exec path">
          <span className="mono-muted">{record.execPath}</span>
        </MetaItem>
        <MetaItem label="Arguments">
          {record.args.length === 0
            ? "None"
            : // Individual tokens, never HTML: an arg is exclave-supplied text.
              record.args.map((arg, index) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: args are positional tokens; the same flag may repeat
                <Fragment key={index}>
                  {index > 0 ? " " : null}
                  <code>{arg}</code>
                </Fragment>
              ))}
        </MetaItem>
        <MetaItem label="Working directory">
          <span className="mono-muted">{record.cwd}</span>
        </MetaItem>
        <div className="detail-meta__item" role="note">
          <span className="detail-meta__label">Reason</span>
          <span className="detail-meta__value">
            {record.reason}
            <span className="mono-muted"> (Exclave-supplied)</span>
          </span>
        </div>
      </div>

      {/* --- Identity -------------------------------------------------- */}
      <div className="detail-meta">
        <MetaItem label="Request ID">{record.id}</MetaItem>
        <MetaItem label="Exclave">
          {exclaveName}
          <span className="mono-muted"> ({record.exclaveId})</span>
        </MetaItem>
        <MetaItem label="Session ID">{record.sessionId ?? "—"}</MetaItem>
        <MetaItem label="Host ID">
          <span className="mono-muted">{record.hostId}</span>
        </MetaItem>
        <MetaItem label="Caller UID">{String(record.callerUid)}</MetaItem>
        <MetaItem label="Profile">{record.profile ?? "—"}</MetaItem>
        <MetaItem label="Timeout">{`${record.timeoutMs} ms`}</MetaItem>
      </div>

      {/* --- Grant & integrity ------------------------------------------ */}
      <div className="detail-meta">
        <MetaItem label="Binary SHA-256">
          <span className="mono-muted">{record.binarySha256}</span>
        </MetaItem>
        <MetaItem label="Grant JTI">{record.jti ?? "—"}</MetaItem>
        <MetaItem label="Grant expires">
          {record.grantExpiresAt !== null ? <Timestamp at={record.grantExpiresAt} /> : "—"}
        </MetaItem>
        <MetaItem label="Created">
          <Timestamp at={record.createdAt} />
        </MetaItem>
        <MetaItem label="Reported">
          {record.reportedAt !== null ? <Timestamp at={record.reportedAt} /> : "—"}
        </MetaItem>
      </div>

      {/* --- Outcome ----------------------------------------------------- */}
      <div className="detail-meta">
        <MetaItem label="Exit code">
          {record.exitCode !== null ? String(record.exitCode) : "—"}
        </MetaItem>
        <MetaItem label="Signal">{record.signal ?? "—"}</MetaItem>
        <MetaItem label="Duration">{formatSudoDuration(record.durationMs)}</MetaItem>
        <MetaItem label="Stdout / Stderr">
          {record.stdoutBytes === null && record.stderrBytes === null
            ? "—"
            : `${formatSudoBytes(record.stdoutBytes)} / ${formatSudoBytes(record.stderrBytes)}`}
        </MetaItem>
        <MetaItem label="Truncated">{reported ? (record.truncated ? "Yes" : "No") : "—"}</MetaItem>
        <MetaItem label="Output SHA-256">
          {record.outputSha256 !== null ? (
            <span className="mono-muted">{record.outputSha256}</span>
          ) : (
            "—"
          )}
        </MetaItem>
      </div>

      <p className="dialog__footnote">
        Command stdout/stderr is never stored by the gateway; only byte counts and SHA-256 digest
        are recorded.
      </p>
    </DialogShell>
  );
}
