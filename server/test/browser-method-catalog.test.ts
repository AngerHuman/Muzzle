import { describe, expect, test } from "bun:test";
import { OPS_METHOD_NAMES } from "@muzzle/protocol/vocabulary";
import { BROWSER_METHODS } from "../src/features/browser/ops";

/**
 * Browser method catalog contract (SSOT F13): the ops handler's dispatch
 * table (BROWSER_METHODS) and the shared cross-feature catalog
 * (OPS_METHOD_NAMES, which the console's ops-log method filter reads) must
 * agree. A dispatched method missing from the shared catalog would render
 * its ops-log rows with a blank method in the console.
 */
describe("browser method catalog contract", () => {
  test("every dispatched browser method is in the shared OPS_METHOD_NAMES catalog", () => {
    const missing = BROWSER_METHODS.filter(
      (method) => !(OPS_METHOD_NAMES as readonly string[]).includes(method),
    );
    expect(missing).toEqual([]);
  });

  test("every catalog browser.* method is dispatched by the ops handler", () => {
    const undispatchable = (OPS_METHOD_NAMES as readonly string[])
      .filter((name) => name.startsWith("browser."))
      .filter((name) => !(BROWSER_METHODS as readonly string[]).includes(name));
    expect(undispatchable).toEqual([]);
  });
});
