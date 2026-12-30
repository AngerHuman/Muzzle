import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import {
  apiErrorMessage,
  apiErrorStatus,
  decideApproval,
  getApproval,
  listSudoRequests,
} from "../api";
import { formatDateTime } from "../format";
import { approvalKindBadgeClass, approvalKindInfo } from "../shared/approval-kind";
import {
  isFailedMaterialization,
  operationStatusLabel,
  operationStatusTone,
} from "../shared/operation-status";
import {
  isOperationSnapshot,
  isSudoRequestRecord,
  type OperationSnapshot,
  type SudoRequestRecord,
} from "../shared/types";
import { Button } from "./Button";
import { DialogShell, MetaItem } from "./Ui";

/** The server's bound for the optional decision note (`DECISION_NOTE_MAX_CHARS`). */
const NOTE_MAX_CHARS = 512;

interface Props {
  /** The operation under review; `null` keeps the dialog closed. */
  operationId: string | null;
  /** Display name of the owning exclave, when the fleet knows it. */
  exclaveName?: string;
  onClose: () => void;
  /** Called with the server-confirmed snapshot after a successful decide. */
  onDecided: (snapshot: OperationSnapshot) => void;
  /**
   * Called when a decide lost a race (409): the parent refreshes its queue
   * and states the conflict inline.
   */
  onConflict?: () => void;
}

/** One sanitized detail row: a label and a plain-text value. */
interface DetailRow {
  label: string;
  value: string;
}

/** Renders one details value as text; arrays join, anything else stringifies. */
function detailText(value: unknown): string {
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) return value.map(detailText).join(", ");
  if (value === null || value === undefined) return "—";
  return JSON.stringify(value);
}

/** One non-empty string detail, or null when the key is absent or malformed. */
function detailString(snapshot: OperationSnapshot, key: string): string | null {
  const value = snapshot.details?.[key];
  return typeof value === "string" && value.trim() !== "" ? value : null;
}

/**
 * The dialog title built from the structured kind + sanitized details, with
 * the secret key (or sudo command) in monospace `<code>` where available.
 * Unknown kinds and rows without the expected detail fall back to the stored
 * summary, so the title is never blank.
 */
function approvalTitle(snapshot: OperationSnapshot): ReactNode {
  switch (snapshot.kind) {
    case "sudo.exec": {
      const command = detailString(snapshot, "command");
      return command === null ? (
        snapshot.summary
      ) : (
        <>
          Sudo: <code>{command}</code>
        </>
      );
    }
    case "secret.plain": {
      const key = detailString(snapshot, "key");
      return key === null ? (
        snapshot.summary
      ) : (
        <>
          Plain read of secret <code>{key}</code>
        </>
      );
    }
    case "secret.inject": {
      const key = detailString(snapshot, "key");
      return key === null ? (
        snapshot.summary
      ) : (
        <>
          Inject of secret <code>{key}</code>
        </>
      );
    }
    case "secret.browser": {
      const key = detailString(snapshot, "secretKey");
      return key === null ? (
        snapshot.summary
      ) : (
        <>
          Browser fill of secret <code>{key}</code>
        </>
      );
    }
    default:
      return snapshot.summary;
  }
}

/**
 * The sanitized detail rows of one operation, per kind. Everything shown here
 * is non-secret metadata the creating adapter stored (`details_json`) plus,
 * for sudo, the audit record's argv — never values, grants or payloads.
 * Unknown keys of a known kind are listed too (the adapters own the shape);
 * an unknown kind shows nothing but the summary.
 */
function detailRows(
  snapshot: OperationSnapshot,
  sudoRecord: SudoRequestRecord | null,
): DetailRow[] {
  const details = snapshot.details ?? {};
  const rows: DetailRow[] = [];
  const push = (label: string, key: string): void => {
    if (key in details) rows.push({ label, value: detailText(details[key]) });
  };

  switch (snapshot.kind) {
    case "sudo.exec": {
      // The audit record carries the full argv; the operation details carry
      // the request context. Prefer the record, fall back to the details.
      if (sudoRecord !== null) {
        rows.push(
          { label: "Command", value: sudoRecord.command },
          { label: "Executable", value: sudoRecord.execPath },
          {
            label: "Arguments",
            value: sudoRecord.args.length > 0 ? sudoRecord.args.join(" ") : "—",
          },
          { label: "Working directory", value: sudoRecord.cwd },
          { label: "Host", value: sudoRecord.hostId },
          { label: "Caller UID", value: String(sudoRecord.callerUid) },
          { label: "Reason", value: sudoRecord.reason },
        );
        return rows;
      }
      push("Command", "command");
      push("Executable", "execPath");
      push("Working directory", "cwd");
      push("Host", "hostId");
      push("Caller UID", "callerUid");
      push("Reason", "reason");
      push("Arguments", "argsCount");
      return rows;
    }
    case "secret.plain":
    case "secret.inject": {
      push("Secret key", "key");
      push("Mode", "mode");
      push("Field", "field");
      push("Binary", "bin");
      push("Environment keys", "envKeys");
      // Any further metadata key the adapter stored, listed verbatim.
      for (const key of Object.keys(details)) {
        if (["key", "mode", "field", "bin", "envKeys", "secretId"].includes(key)) continue;
        rows.push({ label: key, value: detailText(details[key]) });
      }
      return rows;
    }
    case "secret.browser": {
      push("Secret key", "secretKey");
      push("Expected host", "expectedHost");
      push("Field", "field");
      push("Ref", "ref");
      push("Mode", "mode");
      for (const key of Object.keys(details)) {
        if (
          ["secretKey", "expectedHost", "field", "ref", "mode", "secretId", "sessionId"].includes(
            key,
          )
        ) {
          continue;
        }
        rows.push({ label: key, value: detailText(details[key]) });
      }
      return rows;
    }
    default:
      return rows;
  }
}

/**
 * The approval detail dialog (0.10.0 PR 4): the full sanitized details of one
 * operation, an optional decision note, and the Approve/Deny decision against
 * `POST /api/approvals/:id/decide`. Double-submits are disabled while a
 * decision is in flight; a 409 (the operation was decided, cancelled or
 * expired by someone else) refreshes the snapshot and states the conflict
 * inline instead of retrying blindly. A 401 rides the shared
 * `UNAUTHORIZED_EVENT` redirect. React text rendering escapes every value —
 * no detail is ever injected as HTML.
 *
 * 0.10.7 T4: a `consumed` snapshot that carries an `errorCode` is a
 * post-consume materialization failure — the status pill renders as an error
 * labeled "failed" (never a clean "ok"), and the error code, the error
 * message and the remediation hint are surfaced below.
 */
export function ApprovalDetailDialog({
  operationId,
  exclaveName,
  onClose,
  onDecided,
  onConflict,
}: Props) {
  const [snapshot, setSnapshot] = useState<OperationSnapshot | null>(null);
  const [sudoRecord, setSudoRecord] = useState<SudoRequestRecord | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState("");
  /** The decision currently in flight; non-null disables both buttons. */
  const [deciding, setDeciding] = useState<"approve" | "deny" | null>(null);
  /**
   * The synchronous in-flight guard: state alone re-renders too late, so two
   * clicks in one tick would both pass a state-only check and double-POST.
   */
  const decidingRef = useRef<"approve" | "deny" | null>(null);
  const noteRef = useRef<HTMLTextAreaElement>(null);
  /**
   * Monotonic sequence of detail reads. Every `load` takes the next number and
   * every await checks it is still current, so a late answer for operation A
   * can never overwrite operation B's state — nor repaint a closed dialog
   * (the effect cleanup bumps the sequence on close and on id change).
   */
  const requestSeq = useRef(0);
  /** True once the note textarea took the automatic focus for this opening. */
  const autoFocusedNote = useRef(false);

  const load = useCallback(
    async (id: string, options: { preserveError?: boolean } = {}): Promise<void> => {
      const seq = ++requestSeq.current;
      const stale = (): boolean => seq !== requestSeq.current;
      setLoading(true);
      // A conflict refresh keeps its inline message; a plain (re)read clears
      // the previous failure.
      if (options.preserveError !== true) setError(null);
      try {
        const fresh = await getApproval(id);
        if (stale()) return;
        if (!isOperationSnapshot(fresh)) {
          setError("The server answered with an unexpected operation shape.");
          return;
        }
        setSnapshot(fresh);
        // The full argv lives on the sudo audit record, not the operation
        // details; fetch it for sudo.exec rows only.
        if (fresh.kind === "sudo.exec") {
          try {
            const audit = await listSudoRequests({ requestId: id });
            if (stale()) return;
            const record = audit.requests[0];
            setSudoRecord(record !== undefined && isSudoRequestRecord(record) ? record : null);
          } catch {
            if (stale()) return;
            // The argv is a convenience here: the details still render without
            // it, so an audit-read failure must not block the decision.
            setSudoRecord(null);
          }
        } else {
          setSudoRecord(null);
        }
      } catch (cause) {
        if (stale()) return;
        setError(apiErrorMessage(cause, "The operation could not be loaded."));
      } finally {
        if (!stale()) setLoading(false);
      }
    },
    [],
  );

  useEffect(() => {
    // Closing or switching the operation invalidates any read in flight, so
    // its late answer cannot repaint this dialog.
    requestSeq.current += 1;
    autoFocusedNote.current = false;
    if (operationId === null) return;
    setSnapshot(null);
    setSudoRecord(null);
    setNote("");
    setDeciding(null);
    decidingRef.current = null;
    void load(operationId);
    return () => {
      requestSeq.current += 1;
    };
  }, [operationId, load]);

  const decide = useCallback(
    async (decision: "approve" | "deny") => {
      // Double-submit guard: one decision in flight at a time.
      if (decidingRef.current !== null || snapshot === null || operationId === null) return;
      if (snapshot.status !== "waiting_human") return;
      decidingRef.current = decision;
      setDeciding(decision);
      setError(null);
      try {
        const updated = await decideApproval(operationId, {
          decision,
          note: note.trim() === "" ? undefined : note.trim(),
        });
        onDecided(updated);
        onClose();
      } catch (cause) {
        if (apiErrorStatus(cause) === 409) {
          // Someone else decided, or the row expired: show the committed
          // state instead of retrying, and let the parent refresh its queue.
          setError(
            "This operation was already decided or expired. The current state is shown below.",
          );
          onConflict?.();
          void load(operationId, { preserveError: true });
        } else {
          setError(apiErrorMessage(cause, "The decision could not be saved."));
        }
      } finally {
        decidingRef.current = null;
        setDeciding(null);
      }
    },
    [snapshot, operationId, note, onDecided, onClose, onConflict, load],
  );

  const open = operationId !== null;
  const decidable = snapshot !== null && snapshot.status === "waiting_human";
  const rows = snapshot !== null ? detailRows(snapshot, sudoRecord) : [];
  const kind = snapshot !== null ? approvalKindInfo(snapshot.kind) : null;

  /**
   * The note textarea mounts only once the snapshot arrives, so DialogShell's
   * open-time focus cannot reach it. Take the focus when it mounts — once per
   * opening — instead of leaving the caret on an automatic fallback button.
   */
  useEffect(() => {
    if (!decidable || autoFocusedNote.current) return;
    autoFocusedNote.current = true;
    noteRef.current?.focus();
  }, [decidable]);

  return (
    <DialogShell
      open={open}
      eyebrow="Approval request"
      title={snapshot !== null ? approvalTitle(snapshot) : "Approval request"}
      titleId="approval-detail-title"
      className="dialog--approval"
      onClose={onClose}
      blocked={deciding !== null}
      error={error}
      actions={
        <div className="dialog__actions">
          <Button variant="ghost" onClick={onClose} disabled={deciding !== null}>
            Close
          </Button>
          {decidable ? (
            <>
              <Button
                variant="danger"
                icon="x"
                loading={deciding === "deny"}
                disabled={deciding !== null}
                onClick={() => void decide("deny")}
              >
                Deny
              </Button>
              <Button
                icon="check"
                loading={deciding === "approve"}
                disabled={deciding !== null}
                onClick={() => void decide("approve")}
              >
                Approve
              </Button>
            </>
          ) : null}
        </div>
      }
    >
      {loading && snapshot === null ? <p className="dialog__note">Loading operation…</p> : null}

      {snapshot !== null ? (
        <>
          <div className="detail-meta">
            <MetaItem label="Kind">
              <span className="approval-kind">
                <span className={approvalKindBadgeClass(snapshot.kind)} title={snapshot.kind}>
                  {kind?.label ?? snapshot.kind}
                </span>
                <span className="mono-muted approval-kind__wire">{snapshot.kind}</span>
              </span>
            </MetaItem>
            <MetaItem label="Status">
              <span
                className={`status-pill status-pill--${operationStatusTone(snapshot.status, snapshot.errorCode)}`}
              >
                <span className="status-dot" />
                {operationStatusLabel(snapshot.status, snapshot.errorCode)}
              </span>
            </MetaItem>
            {exclaveName !== undefined ? <MetaItem label="Exclave">{exclaveName}</MetaItem> : null}
            <MetaItem label="Operation">
              <span className="mono-muted">{snapshot.operationId}</span>
            </MetaItem>
            {snapshot.expiresAt !== null ? (
              <MetaItem label="Expires">
                <time dateTime={snapshot.expiresAt} title={snapshot.expiresAt}>
                  {formatDateTime(snapshot.expiresAt)}
                </time>
              </MetaItem>
            ) : null}
            {snapshot.decisionActor !== undefined ? (
              <MetaItem label="Decided by">{snapshot.decisionActor}</MetaItem>
            ) : null}
            {snapshot.decisionNote !== undefined ? (
              <MetaItem label="Decision note">{snapshot.decisionNote}</MetaItem>
            ) : null}
            {snapshot.errorCode !== undefined ? (
              <MetaItem label="Error">{snapshot.errorCode}</MetaItem>
            ) : null}
            {snapshot.errorMessage !== undefined ? (
              <MetaItem label="Error detail">{snapshot.errorMessage}</MetaItem>
            ) : null}
          </div>

          {kind?.description ? <p className="dialog__note">{kind.description}</p> : null}

          {snapshot.status === "expired" ? (
            <p className="dialog__note">
              This operation expired before the exclave claimed it — the claim window after approval
              is 60 s, and an unapproved request expires with its wait window. No grant or value was
              minted; ask the agent to send a fresh request.
            </p>
          ) : null}

          {isFailedMaterialization(snapshot.status, snapshot.errorCode) ? (
            <p className="dialog__note">
              This operation was consumed, but its materialization failed ({snapshot.errorCode}) —
              the run never happened and no grant or value was minted. Ask the agent to send a fresh
              request.
            </p>
          ) : null}

          {rows.length > 0 ? (
            <div className="detail-meta">
              {rows.map((row) => (
                <MetaItem key={row.label} label={row.label}>
                  {row.value}
                </MetaItem>
              ))}
            </div>
          ) : null}

          {decidable ? (
            <div className="field">
              <label className="field__label" htmlFor="approval-note">
                Decision note (optional)
              </label>
              <textarea
                ref={noteRef}
                id="approval-note"
                className="input input--area"
                value={note}
                maxLength={NOTE_MAX_CHARS}
                rows={2}
                placeholder="Why this decision…"
                onChange={(event) => setNote(event.target.value)}
                disabled={deciding !== null}
              />
              <span className="field__hint">
                Stored with the decision and shown in the history. At most {NOTE_MAX_CHARS}{" "}
                characters.
              </span>
            </div>
          ) : null}
        </>
      ) : null}
    </DialogShell>
  );
}
