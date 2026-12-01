import { useCallback, useEffect, useRef, useState } from "react";
import { apiErrorMessage } from "../api";

export interface AsyncResource<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  /** Reads again, keeping the current data on screen until the answer lands. */
  reload: () => void;
  /** For values that arrive outside the read: a live frame, a mutation answer. */
  setData: (update: T | ((current: T | null) => T | null)) => void;
}

export interface AsyncOptions {
  /** Shown when the failure is not an `ApiError` with a server message. */
  fallback: string;
  /** Overrides the default `ApiError`-message mapping, e.g. for a 404 capability. */
  mapError?: (cause: unknown) => string;
  /** Defers the read until the caller needs the value; `false` reads nothing. */
  enabled?: boolean;
}

/**
 * One read, one `{ data, error, loading }` triple, and a `reload` that runs the
 * same read again. `load` is the dependency: pass a `useCallback` (or a module
 * function) and a change of its own dependencies — a filter, say — re-reads the
 * resource. An answer for a superseded read is dropped instead of painting over
 * the newer one.
 */
export function useAsync<T>(load: () => Promise<T>, options: AsyncOptions): AsyncResource<T> {
  const fallback = options.fallback;
  const enabled = options.enabled ?? true;
  const mapErrorRef = useRef(options.mapError);
  useEffect(() => {
    mapErrorRef.current = options.mapError;
  });

  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(enabled);
  // Every read takes a generation; only the newest one may write.
  const generation = useRef(0);

  const read = useCallback(() => {
    if (!enabled) {
      // Switching the read off mid-flight burns its generation (the effect
      // cleanup does that), so the answer's `finally` may not release the
      // spinner any more. Nothing else will: release it here.
      setLoading(false);
      return;
    }

    generation.current += 1;
    const current = generation.current;
    setLoading(true);

    load()
      .then((result) => {
        if (current !== generation.current) return;
        setData(result);
        setError(null);
      })
      .catch((cause: unknown) => {
        if (current !== generation.current) return;
        setError(mapErrorRef.current?.(cause) ?? apiErrorMessage(cause, fallback));
      })
      .finally(() => {
        if (current === generation.current) setLoading(false);
      });
  }, [load, fallback, enabled]);

  useEffect(() => {
    read();

    // A read still in flight when the dependency changes (or the page
    // unmounts) must not be able to set state afterwards.
    return () => {
      generation.current += 1;
    };
  }, [read]);

  return { data, error, loading, reload: read, setData };
}
