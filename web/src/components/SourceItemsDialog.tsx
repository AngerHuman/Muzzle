import { useCallback, useEffect, useRef, useState } from "react";
import { apiErrorMessage, bindSourceItem, listSourceItems } from "../api";
import { isSourceItem, type SourceItem, type SourceSummary } from "../shared/types";
import { Button } from "./Button";
import { DialogShell } from "./Ui";

interface Props {
  open: boolean;
  source: SourceSummary | null;
  onClose: () => void;
  /** Called after a successful bind so the page can reload its facts. */
  onBound: () => void;
}

/**
 * Pick an item from an external source and bind it as a policy row.
 *
 * The dialog renders whatever the source reports: field names come from each
 * item's own `fieldPresence`, never from a vocabulary the SPA keeps, so a
 * provider whose payload keys are not Bitwarden's is still usable here.
 */
export function SourceItemsDialog({ open, source, onClose, onBound }: Props) {
  const [items, setItems] = useState<SourceItem[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [binding, setBinding] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Every read takes a generation: an answer for a previous source must not
  // land under the title of the current one, and neither may land after the
  // dialog is gone.
  const generation = useRef(0);

  const load = useCallback(async () => {
    if (!source) return;
    generation.current += 1;
    const current = generation.current;

    // The rows of the previous source must not sit under the new title while
    // this read is in flight: Bind would pair their externalRef with this
    // source's id and bind an item from the wrong store.
    setItems(null);
    setLoading(true);
    setError(null);

    try {
      const rows = await listSourceItems(source.id);
      if (current !== generation.current) return;
      setItems(rows.filter(isSourceItem));
    } catch (loadError) {
      if (current !== generation.current) return;
      setError(apiErrorMessage(loadError, "The item list is unavailable."));
    } finally {
      if (current === generation.current) setLoading(false);
    }
  }, [source]);

  useEffect(() => {
    if (!open) return;
    void load();

    // Closing while the read is out abandons it: a closed dialog must not go
    // on writing rows and errors it will never show, and the next open reads
    // for itself anyway.
    return () => {
      generation.current += 1;
    };
  }, [open, load]);

  useEffect(() => {
    return () => {
      generation.current += 1;
    };
  }, []);

  const bind = async (item: SourceItem) => {
    if (!source) return;
    setBinding(item.externalRef);
    setError(null);
    try {
      await bindSourceItem(source.id, { externalRef: item.externalRef });
      onBound();
    } catch (bindError) {
      setError(apiErrorMessage(bindError, "Could not bind this item."));
    } finally {
      setBinding(null);
    }
  };

  return (
    <DialogShell
      open={open}
      eyebrow="External items"
      title={source ? `Items in ${source.name}` : "Items"}
      titleId="source-items-title"
      onClose={onClose}
      blocked={binding !== null}
      error={error}
      actions={
        <div className="dialog__actions">
          {/* `blocked` covers Escape, the backdrop and the head button; a
              caller that writes its own actions has to hold this one too. */}
          <Button variant="ghost" onClick={onClose} disabled={binding !== null}>
            Close
          </Button>
        </div>
      }
    >
      {loading && !items ? (
        <p className="mono-muted">Reading the source…</p>
      ) : items && items.length > 0 ? (
        <table className="data-table">
          <thead>
            <tr>
              <th>Item</th>
              <th>Type</th>
              <th>Fields</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr key={item.externalRef}>
                <td>
                  <div className="exclave-cell__copy">
                    <span className="exclave-cell__name">{item.label ?? item.externalRef}</span>
                    <span className="exclave-cell__id">{item.externalRef}</span>
                    {item.deletedAt ? (
                      <span
                        className="status-pill status-pill--err"
                        title={`The source moved this item to its trash on ${item.deletedAt}. Restore it there before binding.`}
                      >
                        <span className="status-dot" />
                        In trash
                      </span>
                    ) : null}
                  </div>
                </td>
                <td>
                  <span className="mono-muted">{item.type}</span>
                </td>
                <td>
                  <span className="mono-muted">
                    {Object.entries(item.fieldPresence)
                      .filter(([, present]) => present)
                      .map(([name]) => name)
                      .join(", ") || "—"}
                  </span>
                </td>
                <td>
                  <Button
                    variant="quiet"
                    size="small"
                    icon="key"
                    loading={binding === item.externalRef}
                    onClick={() => void bind(item)}
                    disabled={binding !== null || item.deletedAt != null || !item.decryptable}
                  >
                    {binding === item.externalRef ? "Binding…" : "Bind"}
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : error ? null : (
        // An empty answer and a failed read are not the same claim: with an
        // error the shell already says what went wrong.
        <p className="mono-muted">
          This source reported no items. Check its credential and probe it first.
        </p>
      )}
    </DialogShell>
  );
}
