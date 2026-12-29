import type { ReactNode } from "react";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { probeSession } from "../api";
import { type AdminEventsHandle, openAdminEvents } from "./admin-events";
import {
  type AdminEvent,
  type AdminOperationProjection,
  type ExclaveRecord,
  type ExclaveSudoState,
  isAdminOperationProjection,
  isExclaveRecord,
  LEGACY_SUDO,
} from "./types";

/** Who owns the fleet table at each point of the socket's lifecycle. */
export type AdminPhase = "connecting" | "live" | "degraded";

/**
 * The app's single admin connection. Pages read the fleet from here and
 * subscribe for the frames they care about (log tail, session upserts); the
 * socket itself is owned once, so navigating between tabs neither reconnects
 * nor re-snapshots.
 */
export interface AdminLive {
  phase: AdminPhase;
  /** The hub's fleet, or null before the first successful read. */
  exclaves: ExclaveRecord[] | null;
  /**
   * The live pending-approval queue (0.10.0 PR 4): `requiresApproval === true`
   * operations in `waiting_human`, projected from the snapshot's
   * `pendingApprovals` and kept current by `operation.created` /
   * `operation.updated`. Sync `always` operations (`requiresApproval ===
   * false`) never enter it, so the sidebar badge cannot spam. Empty until the
   * first snapshot or event arrives.
   */
  pendingApprovals: AdminOperationProjection[];
  /**
   * True once a snapshot owns the table. Answers synchronously (reads the
   * current phase, not the render's copy) — REST callbacks compare against
   * the phase at resolve time, not at request time.
   */
  isLive(): boolean;
  /** Raw socket write; false means the feed is down and the intent is lost. */
  send(payload: unknown): boolean;
  /** Ask the hub for a fresh snapshot (REST is the caller's fallback). */
  resync(): boolean;
  /** Every hub frame, after the shared fleet state has been updated. */
  subscribe(listener: (event: AdminEvent) => void): () => void;
  /** REST cold start / fallback: applies only while no snapshot owns the table. */
  seed(rows: ExclaveRecord[]): void;
  /** A local action's server-confirmed record (build, download, merge). */
  upsert(record: ExclaveRecord): void;
  remove(exclaveId: string): void;
  bumpDownloads(exclaveId: string): void;
  /** Narrow functional update of `exclave.sudo` (H29): never touches presence. */
  patchSudo(exclaveId: string, patch: Partial<ExclaveSudoState>): void;
}

const AdminLiveContext = createContext<AdminLive | null>(null);

export function useAdminLive(): AdminLive {
  const value = useContext(AdminLiveContext);
  if (!value) throw new Error("useAdminLive must be used inside <AdminLiveProvider>");
  return value;
}

/**
 * Upsert a full record into the fleet. The download tally is a server-side
 * counter echoed by local actions; never let an event assembled before a
 * download roll it backwards.
 */
export function mergeExclave(
  current: ExclaveRecord[] | null,
  record: ExclaveRecord,
): ExclaveRecord[] {
  if (!current) return [record];
  if (!current.some((item) => item.id === record.id)) return [record, ...current];
  return current.map((item) =>
    item.id === record.id
      ? {
          ...item,
          ...record,
          downloads: Math.max(item.downloads ?? 0, record.downloads ?? 0),
        }
      : item,
  );
}

/**
 * True when a projection belongs in the pending-approval queue: it requested
 * a human decision AND is still waiting for one. Exported so every consumer
 * (badge, toast notifier, queue page) applies the same filter — a created
 * event that is already past `waiting_human` must not toast or badge.
 */
export function isPendingApproval(operation: AdminOperationProjection): boolean {
  return operation.requiresApproval === true && operation.status === "waiting_human";
}

/**
 * Upserts one operation event into the pending queue: a `waiting_human` row
 * with `requiresApproval` joins (newest first), any other transition (decide,
 * claim, cancel, expiry) or a sync `always` operation removes it.
 */
function mergePendingApproval(
  current: AdminOperationProjection[],
  operation: AdminOperationProjection,
): AdminOperationProjection[] {
  const without = current.filter((item) => item.operationId !== operation.operationId);
  return isPendingApproval(operation) ? [operation, ...without] : without;
}

export function AdminLiveProvider({ children }: { children: ReactNode }) {
  const [exclaves, setExclaves] = useState<ExclaveRecord[] | null>(null);
  const [pendingApprovals, setPendingApprovals] = useState<AdminOperationProjection[]>([]);
  const [phase, setPhase] = useState<AdminPhase>("connecting");
  /** True once a snapshot has been applied: from then on REST may not seed. */
  const sawSnapshot = useRef(false);
  const phaseRef = useRef<AdminPhase>("connecting");
  const handleRef = useRef<AdminEventsHandle | null>(null);
  const listeners = useRef(new Set<(event: AdminEvent) => void>());
  const reqId = useRef(0);

  const notify = useCallback((event: AdminEvent): void => {
    for (const listener of listeners.current) listener(event);
  }, []);

  /**
   * The feed is not usable. `connecting` is only the first attempt still in
   * flight — a cold start against a dead socket would otherwise say
   * "Connecting…" forever, long after REST painted the table.
   */
  const markDegraded = useCallback(() => {
    if (phaseRef.current === "degraded") return;
    phaseRef.current = "degraded";
    setPhase("degraded");
  }, []);

  useEffect(() => {
    const handle = openAdminEvents({
      onEvent(event) {
        if (event.type === "snapshot") {
          if (!Array.isArray(event.exclaves)) {
            // Garbage answer: keep the last honest paint and let consumers
            // (the Refresh spinner) learn that a frame did arrive.
            console.warn("admin events: snapshot without exclaves array", event);
            notify(event);
            return;
          }
          const rows = event.exclaves.filter((row): row is ExclaveRecord => isExclaveRecord(row));
          if (rows.length !== event.exclaves.length) {
            console.warn("admin events: snapshot contained malformed exclave rows", event);
          }
          if (rows.length === 0 && event.exclaves.length > 0) {
            // Every row was garbage: a protocol anomaly, not an empty fleet.
            notify(event);
            return;
          }
          sawSnapshot.current = true;
          phaseRef.current = "live";
          setPhase("live");
          setExclaves(rows);
          // The snapshot owns the pending queue too: malformed rows are
          // dropped, and a server that predates the field answers none.
          const pending = Array.isArray(event.pendingApprovals) ? event.pendingApprovals : [];
          setPendingApprovals(pending.filter(isAdminOperationProjection).filter(isPendingApproval));
          notify(event);
          return;
        }

        // Only the hub that owns the baseline makes its events authoritative:
        // before the first snapshot (or while degraded) the table belongs to
        // the last honest paint, not to stray frames. Frames still reach
        // listeners — they validate what they consume themselves.
        if (phaseRef.current === "live") {
          switch (event.type) {
            case "exclave.created":
              if (isExclaveRecord(event.exclave)) {
                setExclaves((current) => mergeExclave(current, event.exclave));
              }
              break;
            case "exclave.deleted":
              setExclaves((current) =>
                current ? current.filter((item) => item.id !== event.exclaveId) : current,
              );
              break;
            case "exclave.updated":
              // Sudo mutations and posture updates arrive as full records;
              // merge them like any other authoritative refresh.
              if (isExclaveRecord(event.exclave)) {
                setExclaves((current) => mergeExclave(current, event.exclave));
              }
              break;
            case "exclave.connected":
            case "exclave.disconnected":
            case "exclave.revoked":
            case "session.conflict":
              if (isExclaveRecord(event.exclave)) {
                setExclaves((current) => mergeExclave(current, event.exclave));
              }
              break;
            case "operation.created":
            case "operation.updated":
              // The pending queue follows every lifecycle transition; the
              // requiresApproval filter keeps sync `always` sudo out of it.
              if (isAdminOperationProjection(event.operation)) {
                setPendingApprovals((current) => mergePendingApproval(current, event.operation));
              }
              break;
          }
        }
        notify(event);
      },
      onStatus(live) {
        // An open socket is not a baseline: only a snapshot claims `live`.
        // A closed one is not usable, whether or not a snapshot ever arrived.
        if (live) return;
        markDegraded();
      },
      onReconnectAttempt(attempt) {
        // An attempt means the previous one failed. Without this a cold start
        // with an unreachable hub stays "connecting" until the tab is closed.
        markDegraded();
        // A refused upgrade (expired session) and a network failure look the
        // same to a browser socket. Every third attempt, ask REST — a 401
        // there dispatches UNAUTHORIZED_EVENT and the app leaves for /login.
        if (attempt % 3 === 0) void probeSession().catch(() => {});
      },
    });
    handleRef.current = handle;
    return () => {
      handleRef.current = null;
      handle.close();
    };
  }, [notify, markDegraded]);

  const isLive = useCallback((): boolean => phaseRef.current === "live", []);

  const send = useCallback((payload: unknown): boolean => {
    return handleRef.current?.send(payload) ?? false;
  }, []);

  const resync = useCallback((): boolean => {
    reqId.current += 1;
    return handleRef.current?.send({ type: "resync", reqId: reqId.current }) ?? false;
  }, []);

  const subscribe = useCallback((listener: (event: AdminEvent) => void): (() => void) => {
    listeners.current.add(listener);
    return () => {
      listeners.current.delete(listener);
    };
  }, []);

  const seed = useCallback((rows: ExclaveRecord[]): void => {
    // A REST read is a cold start and nothing else: once the hub has sent a
    // snapshot, its table is the truth. The phase is not enough of a guard —
    // a degraded socket still owns the table, and a late REST answer arriving
    // then would replace it with an older fleet.
    if (sawSnapshot.current) return;
    setExclaves(rows);
  }, []);

  const upsert = useCallback((record: ExclaveRecord): void => {
    setExclaves((current) => mergeExclave(current, record));
  }, []);

  const remove = useCallback((exclaveId: string): void => {
    setExclaves((current) => (current ? current.filter((item) => item.id !== exclaveId) : current));
  }, []);

  const bumpDownloads = useCallback((exclaveId: string): void => {
    setExclaves((current) =>
      current
        ? current.map((item) =>
            item.id === exclaveId ? { ...item, downloads: item.downloads + 1 } : item,
          )
        : current,
    );
  }, []);

  const patchSudo = useCallback((exclaveId: string, patch: Partial<ExclaveSudoState>): void => {
    // H29: a server-confirmed sudo mutation merges into the sudo section only,
    // so a WS presence frame that landed in between is never rolled back. A
    // legacy row without `sudo` falls back to LEGACY_SUDO as the merge base.
    setExclaves((current) =>
      current
        ? current.map((item) =>
            item.id === exclaveId
              ? { ...item, sudo: { ...(item.sudo ?? LEGACY_SUDO), ...patch } }
              : item,
          )
        : current,
    );
  }, []);

  const value = useMemo<AdminLive>(
    () => ({
      phase,
      exclaves,
      pendingApprovals,
      isLive,
      send,
      resync,
      subscribe,
      seed,
      upsert,
      remove,
      bumpDownloads,
      patchSudo,
    }),
    [
      phase,
      exclaves,
      pendingApprovals,
      isLive,
      send,
      resync,
      subscribe,
      seed,
      upsert,
      remove,
      bumpDownloads,
      patchSudo,
    ],
  );

  return <AdminLiveContext.Provider value={value}>{children}</AdminLiveContext.Provider>;
}
