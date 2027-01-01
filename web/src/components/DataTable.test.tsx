import { afterEach, describe, expect, test } from "bun:test";
import { act } from "react";
import { cleanup, click, render } from "../../test/render";
import { type Column, DataTable } from "./DataTable";

afterEach(cleanup);

interface Row {
  id: string;
  name: string;
  revoked?: boolean;
}

const rows: Row[] = [
  { id: "a1", name: "alpha" },
  { id: "a2", name: "beta", revoked: true },
];

const columns: Column<Row>[] = [
  {
    key: "name",
    header: "Name",
    // An abbreviation expanded in the tooltip: the header text stays short.
    headerTitle: "Full name of the row",
    render: (row) => row.name,
  },
  {
    key: "actions",
    header: <span className="visually-hidden">Actions</span>,
    headerClassName: "th-actions",
    className: "td-actions",
    render: (row) => (
      <button type="button" data-row={row.id}>
        open
      </button>
    ),
  },
];

function renderTable(overrides: Partial<Parameters<typeof DataTable<Row>>[0]> = {}) {
  const activated: string[] = [];
  render(
    <DataTable
      columns={columns}
      rows={rows}
      rowKey={(row) => row.id}
      empty={<span className="empty">nothing</span>}
      onRowActivate={(row) => activated.push(row.id)}
      {...overrides}
    />,
  );
  return activated;
}

function bodyRows(): HTMLTableRowElement[] {
  return Array.from(document.querySelectorAll<HTMLTableRowElement>(".data-table tbody tr"));
}

describe("DataTable", () => {
  test("renders a header per column and a cell per column", () => {
    renderTable();
    const headers = Array.from(document.querySelectorAll("th")).map((th) => th.className);
    expect(headers).toEqual(["", "th-actions"]);
    expect(bodyRows()).toHaveLength(2);
    expect(bodyRows()[0]?.querySelectorAll("td")).toHaveLength(2);
    expect(bodyRows()[0]?.querySelector("td")?.textContent).toBe("alpha");
  });

  test("a header carries its full text as the tooltip", () => {
    renderTable();
    const headers = document.querySelectorAll("th");
    expect(headers[0]?.getAttribute("title")).toBe("Full name of the row");
    // Nothing to expand: no title attribute rather than an empty one.
    expect(headers[1]?.hasAttribute("title")).toBe(false);
  });

  test("rowClassName adds the row state class and activatable rows are marked", () => {
    renderTable({
      rowClassName: (row) => (row.revoked ? "exclave-row is-revoked" : "exclave-row"),
    });
    const [first, second] = bodyRows();
    expect(first?.className).toBe("exclave-row is-activatable");
    expect(second?.className).toBe("exclave-row is-revoked is-activatable");
  });

  test("rows are marked activatable only when onRowActivate is provided", () => {
    renderTable({ onRowActivate: undefined });
    for (const row of bodyRows()) expect(row.classList.contains("is-activatable")).toBe(false);
  });

  test("loading shows the skeleton instead of rows and of the empty cell", () => {
    renderTable({ loading: true });
    expect(document.querySelectorAll(".skeleton-row").length).toBeGreaterThan(0);
    expect(document.querySelector(".empty")).toBeNull();
  });

  test("an empty list renders the empty node in one full-width cell", () => {
    renderTable({ rows: [] });
    const cell = document.querySelector(".data-table tbody td");
    expect(cell?.getAttribute("colspan")).toBe("2");
    expect(cell?.querySelector(".empty")).not.toBeNull();
  });

  test("clicking a row activates it, a click on a row button does not", () => {
    const activated = renderTable();
    click(".data-table tbody tr");
    expect(activated).toEqual(["a1"]);
    click("[data-row='a2']");
    expect(activated).toEqual(["a1"]);
  });

  test("a row is not a keyboard control", () => {
    const activated = renderTable();
    const row = bodyRows()[0] as HTMLTableRowElement;
    expect(row.tabIndex).toBe(-1);
    expect(row.getAttribute("role")).toBeNull();

    act(() => {
      row.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    });
    expect(activated).toEqual([]);
  });

  test("a control in a cell handles the click alone: the row does not double-fire", () => {
    const activated = renderTable();
    const button = document.querySelector("[data-row='a1']") as HTMLButtonElement;
    let own = 0;
    button.addEventListener("click", () => {
      own += 1;
    });

    expect(button.closest("tr")).toBe(bodyRows()[0] ?? null);
    act(() => button.click());

    expect(own).toBe(1);
    expect(activated).toEqual([]);
  });

  test("without onRowActivate a row carries no click handler", () => {
    const activated = renderTable({ onRowActivate: undefined });
    expect(bodyRows()[0]?.tabIndex).toBe(-1);
    expect(bodyRows()[0]?.classList.contains("is-activatable")).toBe(false);
    click(".data-table tbody tr");
    expect(activated).toEqual([]);
  });
});
