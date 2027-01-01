import type { MouseEvent, ReactNode } from "react";
import { TableLoading } from "./Ui";

/** One table column: an identity for React, a header, and the cell content. */
export interface Column<T> {
  key: string;
  header: ReactNode;
  headerClassName?: string;
  headerTitle?: string;
  className?: string;
  render: (row: T) => ReactNode;
}

export interface DataTableProps<T> {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T) => string;
  /** Replaces the body with skeleton rows while the first read is in flight. */
  loading?: boolean;
  loadingRows?: number;
  /** Rendered in a full-width cell when `rows` is empty and not loading. */
  empty: ReactNode;
  tableClassName?: string;
  rowClassName?: (row: T) => string | undefined;
  /**
   * Pointer convenience: the whole row opens something. Keyboard and screen
   * reader users get there through a real control in a cell — a row is not a
   * button, and `role="button"` on it would take the table semantics away.
   */
  onRowActivate?: (row: T) => void;
}

/** Controls inside a row keep their own keyboard handling. */
const INTERACTIVE = "button, a, input, select, textarea";

/**
 * Panel table with one skeleton/rows/empty branch. The page keeps ownership of
 * where an error callout goes: some pages replace the table with it, others
 * keep the last successful read and show the callout above.
 */
export function DataTable<T>({
  columns,
  rows,
  rowKey,
  loading = false,
  loadingRows,
  empty,
  tableClassName,
  rowClassName,
  onRowActivate,
}: DataTableProps<T>) {
  // A row-level action must not swallow the controls inside it: the guard
  // belongs here, not in every cell that happens to hold one.
  const onClick = onRowActivate
    ? (event: MouseEvent<HTMLTableRowElement>, row: T) => {
        if ((event.target as HTMLElement).closest(INTERACTIVE)) return;
        onRowActivate(row);
      }
    : undefined;
  // Mark activatable rows so the stylesheet can give the whole row a pointer
  // cursor (and only those rows). The explicit Review control stays the
  // keyboard/screen-reader path; the row click is a pointer shortcut.
  const rowClass = (row: T): string | undefined => {
    const classes = [rowClassName?.(row)];
    if (onRowActivate) classes.push("is-activatable");
    const joined = classes.filter(Boolean).join(" ");
    return joined === "" ? undefined : joined;
  };

  return (
    <div className="table-wrap">
      <table className={tableClassName ? `data-table ${tableClassName}` : "data-table"}>
        <thead>
          <tr>
            {columns.map((column) => (
              <th key={column.key} className={column.headerClassName} title={column.headerTitle}>
                {column.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {loading ? (
            <TableLoading columns={columns.length} rows={loadingRows} />
          ) : rows.length > 0 ? (
            rows.map((row) => (
              <tr
                key={rowKey(row)}
                className={rowClass(row)}
                onClick={onClick ? (event) => onClick(event, row) : undefined}
              >
                {columns.map((column) => (
                  <td key={column.key} className={column.className}>
                    {column.render(row)}
                  </td>
                ))}
              </tr>
            ))
          ) : (
            <tr>
              <td colSpan={columns.length}>{empty}</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
