import { expect, test } from "bun:test";

/**
 * Declaration-only modules (`export interface`/`type` only) are erased from the
 * runtime graph, so lcov would have no `SF` record for them and the coverage
 * manifest gate would fail. Loading each one here keeps the gate honest: it
 * still fails on a real product file nobody loads, without exempting whole
 * categories of files.
 */
import "../../clients/basic/src/channel/types";
import "../src/core/ops";
import "../src/features/auth/types";
import "../src/features/hub/ports";
import "../src/features/hub/types";
import "../src/features/secrets/types";
import "../src/features/sessions/types";
import "../src/features/stats/types";

test("declaration-only modules are loadable", () => {
  expect(true).toBe(true);
});
