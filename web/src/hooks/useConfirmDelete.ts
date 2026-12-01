import { useCallback, useState } from "react";
import { useAction } from "./useAction";

export interface ConfirmDelete<T> {
  /** The row waiting for confirmation; `null` means the dialog is closed. */
  target: T | null;
  pending: boolean;
  error: string | null;
  /** Arms the dialog for this row, clearing a previous failure. */
  request: (item: T) => void;
  /** Runs the delete; closes the dialog only if it succeeded. */
  confirm: () => Promise<void>;
  /** Closes without deleting; ignored while a delete is in flight. */
  dismiss: () => void;
}

/**
 * The delete flow every list page repeats: an icon button arms a confirm
 * dialog, the dialog runs the mutation, and the dialog cannot be closed while
 * the request is out — a dismissed dialog would take the failure message with
 * it. The dialog stays open on error so the message has somewhere to live.
 *
 * `remove` is called once per confirmation; whatever the row has to say
 * afterwards (toast, live-hub eviction, closing a detail dialog) belongs in
 * the caller's `remove`, not here.
 */
export function useConfirmDelete<T>({
  remove,
  fallback,
}: {
  remove: (item: T) => Promise<void>;
  /** Shown when the failure is not an `ApiError` with a server message. */
  fallback: string;
}): ConfirmDelete<T> {
  const [target, setTarget] = useState<T | null>(null);

  const action = useAction(
    useCallback(
      async (item: T) => {
        await remove(item);
        return true;
      },
      [remove],
    ),
    { fallback },
  );

  const { error, pending, reset, run } = action;

  const request = useCallback(
    (item: T) => {
      reset();
      setTarget(item);
    },
    [reset],
  );

  const confirm = useCallback(async () => {
    if (target === null) return;
    if (await run(target)) setTarget(null);
  }, [run, target]);

  const dismiss = useCallback(() => {
    if (pending) return;
    setTarget(null);
  }, [pending]);

  return { target, pending, error, request, confirm, dismiss };
}
