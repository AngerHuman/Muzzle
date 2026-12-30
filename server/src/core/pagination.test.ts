import { describe, expect, test } from "bun:test";
import {
  BEFORE_CURSOR_MESSAGE,
  decodeCursor,
  encodeCursor,
  keysetBeforeClause,
  pageWithNextCursor,
} from "./pagination";

/**
 * DRY-02 (0.10.12): the shared keyset-pagination contract — cursor round-trips
 * and bad cursors, the keyset clause shape, and the limit+1 page split. The
 * approvals and sudo APIs delegate here; these tests pin the mechanics so the
 * two surfaces cannot drift.
 */

describe("cursor codec", () => {
  test("canonical cursors round-trip byte-exact", () => {
    const cursor = { createdAt: "2026-01-01T00:00:00.000Z", id: "op_abc" };
    const encoded = encodeCursor(cursor);
    expect(encoded).not.toContain("=");
    expect(decodeCursor(encoded)).toEqual(cursor);
  });

  test("anything non-canonical decodes to undefined", () => {
    const good = encodeCursor({ createdAt: "2026-01-01T00:00:00.000Z", id: "op_abc" });
    const cases: Array<[string, string]> = [
      ["noise", "not-a-cursor"],
      ["padded", `${good}=`],
      ["non-JSON", Buffer.from("nope", "utf8").toString("base64url")],
      ["JSON non-object", Buffer.from("42", "utf8").toString("base64url")],
      [
        "missing id",
        Buffer.from(JSON.stringify({ createdAt: "2026-01-01T00:00:00.000Z" })).toString(
          "base64url",
        ),
      ],
      [
        "empty id",
        Buffer.from(JSON.stringify({ createdAt: "2026-01-01T00:00:00.000Z", id: "" })).toString(
          "base64url",
        ),
      ],
      [
        "loose ISO",
        Buffer.from(JSON.stringify({ createdAt: "2026-01-01", id: "x" })).toString("base64url"),
      ],
      [
        "unparseable date",
        Buffer.from(JSON.stringify({ createdAt: "yesterday", id: "x" })).toString("base64url"),
      ],
    ];
    for (const [label, raw] of cases) {
      expect(decodeCursor(raw), label).toBeUndefined();
    }
  });

  test("the refusal message is the one both features answer", () => {
    expect(BEFORE_CURSOR_MESSAGE).toBe(
      "before must be a base64url cursor of { createdAt, id } from a previous page.",
    );
  });
});

describe("keysetBeforeClause", () => {
  test("builds the (created_at, id) tie-break clause and its values", () => {
    const { clause, values } = keysetBeforeClause("o.created_at", "o.id", {
      createdAt: "2026-01-01T00:00:00.000Z",
      id: "op_abc",
    });
    expect(clause).toBe("(o.created_at < ? OR (o.created_at = ? AND o.id < ?))");
    expect(values).toEqual(["2026-01-01T00:00:00.000Z", "2026-01-01T00:00:00.000Z", "op_abc"]);
  });
});

describe("pageWithNextCursor", () => {
  const rows = (count: number) =>
    Array.from({ length: count }, (_, index) => ({
      created_at: `2026-01-01T00:00:${String(index).padStart(2, "0")}.000Z`,
      id: `op_${index}`,
    }));
  const cursorOf = (row: { created_at: string; id: string }) => ({
    createdAt: row.created_at,
    id: row.id,
  });

  test("a short page answers no next cursor", () => {
    const { page, nextCursor } = pageWithNextCursor(rows(3), 5, cursorOf);
    expect(page).toHaveLength(3);
    expect(nextCursor).toBeNull();
  });

  test("an exactly-full page answers no next cursor", () => {
    const { page, nextCursor } = pageWithNextCursor(rows(5), 5, cursorOf);
    expect(page).toHaveLength(5);
    expect(nextCursor).toBeNull();
  });

  test("limit+1 rows slice the page and cursor from its last row", () => {
    const { page, nextCursor } = pageWithNextCursor(rows(6), 5, cursorOf);
    expect(page).toHaveLength(5);
    expect(nextCursor).not.toBeNull();
    expect(decodeCursor(nextCursor as string)).toEqual({
      createdAt: "2026-01-01T00:00:04.000Z",
      id: "op_4",
    });
  });
});
