import { useCallback, useEffect, useState } from "react";
import { apiErrorMessage, bindSourceItem, listSourceItems } from "../api";
import { Icon } from "../icons";
import { isSourceItem, type SourceItem, type SourceSummary } from "../shared/types";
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

  const load = useCallback(async () => {
    if (!source) return;
    setLoading(true);
    setError(null);
    try {
      const rows = await listSourceItems(source.id);
      setItems(rows.filter(isSourceItem));
    } catch (loadError) {
      setError(apiErrorMessage(loadError, "The item list is unavailable."));
    } finally {
      setLoading(false);
    }
  }, [source]);

  useEffect(() => {
    if (open) void load();
  }, [open, load]);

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
          <button className="button button--ghost" type="button" onClick={onClose}>
            Close
          </button>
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
                  <button
                    className="button button--quiet button--small"
                    type="button"
                    onClick={() => void bind(item)}
                    disabled={binding !== null || item.deletedAt != null || !item.decryptable}
                  >
                    <Icon name="key" size={12} />
                    {binding === item.externalRef ? "Binding…" : "Bind"}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="mono-muted">
          This source reported no items. Check its credential and probe it first.
        </p>
      )}
    </DialogShell>
  );
}
