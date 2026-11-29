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
import { type AdminEvent, type ExclaveRecord, isExclaveRecord } from "./types";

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

export function AdminLiveProvider({ children }: { children: ReactNode }) {
  const [exclaves, setExclaves] = useState<ExclaveRecord[] | null>(null);
  const [phase, setPhase] = useState<AdminPhase>("connecting");
  const phaseRef = useRef<AdminPhase>("connecting");
  const handleRef = useRef<AdminEventsHandle | null>(null);
  const listeners = useRef(new Set<(event: AdminEvent) => void>());
  const reqId = useRef(0);

  const notify = useCallback((event: AdminEvent): void => {
    for (const listener of listeners.current) listener(event);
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
          phaseRef.current = "live";
          setPhase("live");
          setExclaves(rows);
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
            case "exclave.connected":
            case "exclave.disconnected":
            case "exclave.revoked":
            case "session.conflict":
              if (isExclaveRecord(event.exclave)) {
                setExclaves((current) => mergeExclave(current, event.exclave));
              }
              break;
          }
        }
        notify(event);
      },
      onStatus(live) {
        // An open socket is not a baseline: only a snapshot claims `live`.
        if (live) return;
        if (phaseRef.current === "live") {
          phaseRef.current = "degraded";
          setPhase("degraded");
        }
      },
      onReconnectAttempt(attempt) {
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
  }, [notify]);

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
    // Apply-time guard: a REST response assembled before the first snapshot
    // must not roll that snapshot back once the hub owns the table.
    if (phaseRef.current === "live") return;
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

  const value = useMemo<AdminLive>(
    () => ({
      phase,
      exclaves,
      isLive,
      send,
      resync,
      subscribe,
      seed,
      upsert,
      remove,
      bumpDownloads,
    }),
    [phase, exclaves, isLive, send, resync, subscribe, seed, upsert, remove, bumpDownloads],
  );

  return <AdminLiveContext.Provider value={value}>{children}</AdminLiveContext.Provider>;
}
