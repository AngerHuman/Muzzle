import { describe, expect, test } from "bun:test";
import {
  isFailedMaterialization,
  operationStatusLabel,
  operationStatusTone,
} from "./operation-status";

/**
 * The truthful operation-status presentation (0.10.7 T4): a `consumed` row
 * that carries an errorCode is a post-consume materialization failure and
 * renders as an error labeled "failed", never as a clean "ok" consumption;
 * every other status keeps its existing tone and label.
 */
describe("operation-status presentation (0.10.7 T4)", () => {
  test("a consumed status with an errorCode is a failed materialization", () => {
    expect(isFailedMaterialization("consumed", "materialization_failed")).toBe(true);
    expect(isFailedMaterialization("consumed", undefined)).toBe(false);
    expect(isFailedMaterialization("ready", "materialization_failed")).toBe(false);
    expect(isFailedMaterialization("failed", undefined)).toBe(false);
  });

  test("the tone renders a failed materialization as an error, never ok", () => {
    expect(operationStatusTone("consumed", "materialization_failed")).toBe("err");
    expect(operationStatusTone("consumed")).toBe("ok");
    expect(operationStatusTone("consumed", undefined)).toBe("ok");
  });

  test("the label reads failed for a failed materialization, the raw status otherwise", () => {
    expect(operationStatusLabel("consumed", "materialization_failed")).toBe("failed");
    expect(operationStatusLabel("consumed")).toBe("consumed");
    expect(operationStatusLabel("waiting_human")).toBe("waiting_human");
  });

  test("every other status keeps its existing tone (no regression)", () => {
    const tones: Array<[string, string]> = [
      ["pending", "warn"],
      ["waiting_human", "warn"],
      ["ready", "active"],
      ["denied", "err"],
      ["failed", "err"],
      ["expired", "offline"],
      ["cancelled", "offline"],
      ["revoked", "revoked"],
    ];
    for (const [status, tone] of tones) {
      expect(operationStatusTone(status)).toBe(tone);
      expect(operationStatusLabel(status)).toBe(status);
    }
    expect(operationStatusTone("unknown_status")).toBe("offline");
  });
});
