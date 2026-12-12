/**
 * Structured local audit for `muzzle-execd` (Phase 2 plan §4.2): one compact
 * JSON line per event, written synchronously so journald picks it up from
 * stderr. The shape is secret-free by construction — there is no field for
 * raw stdout/stderr, for env values, or for the raw argv (only its count and
 * a hash, F24) — so a verbose or secret-carrying command can never bloat (or
 * leak through) the audit trail.
 */

/** What happened: a ran exec, a refusal, or an interrupted/elapsed one. */
export type AuditEvent = "exec" | "refused" | "cancelled" | "timeout";

/** How it ended: success, refusal (`error`), cancel or timeout. */
export type AuditStatus = "ok" | "error" | "cancelled" | "timeout";

/**
 * One audit line. Every field except `ts`/`event`/`hostId`/`status` is
 * optional because a refusal often knows less than a completed exec (a
 * verify failure has no jti, a busy refusal has no process); `JSON.stringify`
 * drops the undefined keys, so the emitted line stays compact.
 */
export interface AuditEntry {
  /** ISO timestamp of the event. */
  ts: string;
  event: AuditEvent;
  hostId: string;
  status: AuditStatus;
  exclaveId?: string;
  requestId?: string;
  jti?: string;
  callerUid?: number;
  callerPid?: number;
  profile?: string | null;
  execPath?: string;
  binarySha256?: string;
  /**
   * How many arguments the command carried, and `sha256(argv.join("\0"))` —
   * the raw args stay out of journald (F24): an argument can carry a secret,
   * a count and a hash cannot.
   */
  argvCount?: number;
  argvSha256?: string;
  cwd?: string;
  exitCode?: number | null;
  signal?: string | null;
  durationMs?: number;
  /** Delivered (possibly truncated) byte counts — never the content. */
  stdoutBytes?: number;
  stderrBytes?: number;
  outputSha256?: string;
  /** Refusal code or a short human reason. */
  reason?: string;
}

/** The sink the runner writes through; the server holds the same reference. */
export interface AuditSink {
  write(entry: AuditEntry): void;
}

/**
 * Builds the audit sink. The default writer appends one JSON line plus `\n`
 * to `process.stderr`; a custom writer (tests, future log shipping) receives
 * the exact same line. Writes are synchronous and never throw: a broken or
 * closed stderr loses audit lines, never an exec that already ran.
 */
export function createAuditSink(write?: (line: string) => void): AuditSink {
  const sink =
    write ??
    ((line: string): void => {
      try {
        process.stderr.write(line);
      } catch {
        // journald plumbing is best-effort; the run itself is not.
      }
    });
  return {
    write(entry: AuditEntry): void {
      try {
        // JSON.stringify drops undefined-valued keys, so optional fields
        // appear only when they were actually known.
        sink(`${JSON.stringify(entry)}\n`);
      } catch {
        // Same rule as the default writer: audit never breaks the pipeline.
      }
    },
  };
}
