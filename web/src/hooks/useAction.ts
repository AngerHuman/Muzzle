import { useCallback, useEffect, useRef, useState } from "react";
import { apiErrorMessage } from "../api";

export interface Action<Args extends unknown[], R> {
  /** Runs the action; `null` means it failed and `error` holds the message. */
  run: (...args: Args) => Promise<R | null>;
  pending: boolean;
  error: string | null;
  reset: () => void;
}

export interface ActionOptions {
  /** Shown when the failure is not an `ApiError` with a server message. */
  fallback: string;
}

/**
 * A mutating call with its pending flag and its error text. Callers get `null`
 * back on failure so the success path reads as one `if` instead of a
 * try/catch that has to reset two pieces of state.
 */
export function useAction<Args extends unknown[], R>(
  act: (...args: Args) => Promise<R>,
  options: ActionOptions,
): Action<Args, R> {
  const fallback = options.fallback;
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const alive = useRef(true);
  /**
   * Runs that overlap. A second `run` before the first settles (a double
   * click, a programmatic call) must not see `pending` drop when the *first*
   * one finishes — the spinner belongs to the last request still out.
   */
  const inFlight = useRef(0);

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const run = useCallback(
    async (...args: Args): Promise<R | null> => {
      inFlight.current += 1;
      setPending(true);
      setError(null);

      try {
        const result = await act(...args);
        return result;
      } catch (cause) {
        if (alive.current) setError(apiErrorMessage(cause, fallback));
        return null;
      } finally {
        inFlight.current -= 1;
        if (alive.current && inFlight.current === 0) setPending(false);
      }
    },
    [act, fallback],
  );

  const reset = useCallback(() => setError(null), []);

  return { run, pending, error, reset };
}
