import { describe, expect, test } from "bun:test";
import { OPERATION_KINDS } from "@muzzle/protocol/operations";
import { approvalKindBadgeClass, approvalKindInfo } from "./approval-kind";

describe("approval kind registry", () => {
  test("every protocol operation kind has human metadata and a title spec", () => {
    for (const kind of OPERATION_KINDS) {
      const info = approvalKindInfo(kind);
      expect(info.label).not.toBe(kind);
      expect(info.tone).not.toBeNull();
      expect(info.description).not.toBeNull();
      expect(info.title).not.toBeNull();
      expect(info.title?.prefix).not.toBe("");
      expect(info.title?.detailKey).not.toBe("");
      expect(approvalKindBadgeClass(kind)).toBe(`type-badge type-badge--${info.tone}`);
    }
  });

  test("unknown kinds keep their wire name and no tone, description or title", () => {
    expect(approvalKindInfo("custom.kind")).toEqual({
      label: "custom.kind",
      tone: null,
      description: null,
      title: null,
    });
    expect(approvalKindBadgeClass("custom.kind")).toBe("type-badge");
  });
});
