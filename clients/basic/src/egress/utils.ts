/**
 * Small shared helpers for the egress tree.
 *
 * This module lives INSIDE clients/basic/src/egress on purpose: the tree is
 * deployed self-contained (the browser-e2e image copies only this directory,
 * see e2e/browser/Dockerfile), so nothing here may import from outside it —
 * enforced by scripts/check-boundaries.test.ts ("egress tree is
 * self-contained").
 */

/**
 * Render a thrown value as a message string WITHOUT ever throwing itself.
 * `String(value)` throws for objects with no primitive conversion (e.g. a
 * null-prototype object), and `error.message` can be a getter that throws —
 * an error-formatting path must never become a second crash. Used wherever
 * a caught value is logged or serialized into a response.
 */
export function messageOf(error: unknown): string {
  try {
    if (error instanceof Error) {
      const message = error.message;
      if (typeof message === "string") return message;
    }
    return String(error);
  } catch {
    return "unprintable error value";
  }
}
