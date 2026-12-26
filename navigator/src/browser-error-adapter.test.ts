/**
 * Unit tests for the browser error compatibility adapter
 * (navigator/src/browser-error-adapter.ts, F23 / ticket 10332).
 *
 * Pure classification tests — no browser, no session: every branch of
 * classifyNavigationError (including the precedence order and the
 * captured-response gating that keeps arbitrary errors from becoming fake
 * successes) and every isPlaywrightTimeoutError signal (typed Playwright
 * TimeoutError, name fallback, message-pattern fallback, and the
 * non-Error guard).
 *
 * The engine strings below are the pinned browser build's version quirks
 * (see the adapter module header); they appear here only as classification
 * inputs, never as surfaced messages.
 */
import { describe, expect, test } from "bun:test";
import { errors as playwrightErrors } from "playwright-core";
import {
  classifyNavigationError,
  isPlaywrightTimeoutError,
  type NavigationErrorContext,
} from "./browser-error-adapter";

const NO_CAPTURE: NavigationErrorContext = { downloadCaptured: false };

function captured(status: number, attachment = false): NavigationErrorContext {
  return {
    captured: { status, url: "https://example.com/x", attachment },
    downloadCaptured: false,
  };
}

describe("classifyNavigationError", () => {
  describe("proxy_forbidden", () => {
    test("matches the Firefox egress-proxy refusal string", () => {
      const err = new Error("NS_ERROR_PROXY_FORBIDDEN: proxy refused the CONNECT");
      expect(classifyNavigationError(err, NO_CAPTURE)).toBe("proxy_forbidden");
    });

    test("wins over every captured-response shape (precedence pin)", () => {
      // An egress refusal keeps its structured mapping even when a main-frame
      // response was captured before the rejection.
      const err = new Error(
        "NS_ERROR_PROXY_FORBIDDEN while loading NS_ERROR_NET_EMPTY_RESPONSE page",
      );
      expect(classifyNavigationError(err, captured(500))).toBe("proxy_forbidden");
      expect(classifyNavigationError(err, captured(404, true))).toBe("proxy_forbidden");
    });

    test("does not match a mere mention without the exact marker", () => {
      const err = new Error("proxy forbidden by policy");
      expect(classifyNavigationError(err, NO_CAPTURE)).toBe("unknown");
    });
  });

  describe("empty_http_error", () => {
    test("matches each engine variant against a captured 4xx/5xx response", () => {
      for (const marker of [
        "NS_ERROR_NET_EMPTY_RESPONSE",
        "NS_ERROR_NET_ERROR_RESPONSE",
        "ERR_HTTP_RESPONSE_CODE_FAILURE",
      ]) {
        const err = new Error(`goto rejected: ${marker}`);
        expect(classifyNavigationError(err, captured(500))).toBe("empty_http_error");
        expect(classifyNavigationError(err, captured(404))).toBe("empty_http_error");
      }
    });

    test("requires the captured response (no capture, no conversion)", () => {
      const err = new Error("goto rejected: NS_ERROR_NET_EMPTY_RESPONSE");
      expect(classifyNavigationError(err, NO_CAPTURE)).toBe("unknown");
    });

    test("requires status >= 400 (a captured 2xx/3xx is not an error page)", () => {
      const err = new Error("goto rejected: NS_ERROR_NET_EMPTY_RESPONSE");
      expect(classifyNavigationError(err, captured(200))).toBe("unknown");
      expect(classifyNavigationError(err, captured(302))).toBe("unknown");
    });

    test("wins over download_starting when both shapes are present", () => {
      // Behavior pin: the captured error-page shape is checked before the
      // download branch, so a captured 5xx empty-body rejection never waits
      // for a download even if a download event also fired.
      const err = new Error("goto rejected: NS_ERROR_NET_EMPTY_RESPONSE");
      const ctx: NavigationErrorContext = { ...captured(503), downloadCaptured: true };
      expect(classifyNavigationError(err, ctx)).toBe("empty_http_error");
    });
  });

  describe("attachment_aborted", () => {
    test("matches both abort variants for a captured 4xx attachment", () => {
      for (const marker of ["NS_BINDING_ABORTED", "ERR_ABORTED"]) {
        const err = new Error(`goto rejected: ${marker}`);
        expect(classifyNavigationError(err, captured(404, true))).toBe("attachment_aborted");
      }
    });

    test("requires the attachment flag (0.9.6 negative scope pin)", () => {
      const err = new Error("goto rejected: NS_BINDING_ABORTED");
      expect(classifyNavigationError(err, captured(404, false))).toBe("unknown");
      expect(classifyNavigationError(err, NO_CAPTURE)).toBe("unknown");
    });

    test("requires status >= 400", () => {
      const err = new Error("goto rejected: NS_BINDING_ABORTED");
      expect(classifyNavigationError(err, captured(200, true))).toBe("unknown");
    });

    test("wins over download_starting when both shapes are present", () => {
      // A captured 404 attachment aborting goto is the error-page shape, not
      // a download — even if the message also mentions a download.
      const err = new Error("goto rejected: NS_BINDING_ABORTED (Download is starting)");
      expect(classifyNavigationError(err, captured(404, true))).toBe("attachment_aborted");
    });
  });

  describe("download_starting", () => {
    test("matches the Playwright download rejection string", () => {
      const err = new Error("Page.navigate failed: Download is starting");
      expect(classifyNavigationError(err, NO_CAPTURE)).toBe("download_starting");
    });

    test("matches a captured download event even with an unrelated message", () => {
      const err = new Error("goto rejected: something else entirely");
      const ctx: NavigationErrorContext = { ...NO_CAPTURE, downloadCaptured: true };
      expect(classifyNavigationError(err, ctx)).toBe("download_starting");
    });

    test("matches a captured download event for a non-Error rejection", () => {
      // Behavior pin: a non-Error rejection classifies from an empty message,
      // so only the download-capture signal can lift it out of unknown.
      const ctx: NavigationErrorContext = { ...NO_CAPTURE, downloadCaptured: true };
      expect(classifyNavigationError("string rejection", ctx)).toBe("download_starting");
      expect(classifyNavigationError(null, ctx)).toBe("download_starting");
    });
  });

  describe("unknown", () => {
    test("classifies arbitrary engine errors as unknown", () => {
      expect(classifyNavigationError(new Error("NS_ERROR_CONNECTION_REFUSED"), NO_CAPTURE)).toBe(
        "unknown",
      );
      expect(classifyNavigationError(new Error("Target closed"), NO_CAPTURE)).toBe("unknown");
    });

    test("classifies non-Error rejections without a download capture as unknown", () => {
      expect(classifyNavigationError("string rejection", NO_CAPTURE)).toBe("unknown");
      expect(classifyNavigationError(null, NO_CAPTURE)).toBe("unknown");
      expect(classifyNavigationError(undefined, NO_CAPTURE)).toBe("unknown");
      expect(classifyNavigationError(42, NO_CAPTURE)).toBe("unknown");
      expect(classifyNavigationError({ message: "NS_ERROR_PROXY_FORBIDDEN" }, NO_CAPTURE)).toBe(
        "unknown",
      );
    });

    test("never throws on hostile inputs", () => {
      const hostile = [new Error(""), { message: null }, { message: 42 }, Symbol("x"), Number.NaN];
      for (const err of hostile) {
        expect(() => classifyNavigationError(err, NO_CAPTURE)).not.toThrow();
      }
    });
  });
});

describe("isPlaywrightTimeoutError", () => {
  test("accepts the typed Playwright TimeoutError (preferred signal)", () => {
    const err = new playwrightErrors.TimeoutError("Timeout 5000ms exceeded.");
    expect(err).toBeInstanceOf(Error);
    expect(isPlaywrightTimeoutError(err)).toBe(true);
  });

  test("accepts a mocked error carrying the TimeoutError name (fallback)", () => {
    // Test doubles and same-realm errors from another library copy fail the
    // typed instanceof check but keep Playwright's timeout name.
    const err = new Error("wait for selector failed");
    err.name = "TimeoutError";
    expect(isPlaywrightTimeoutError(err)).toBe(true);
  });

  test("accepts the Playwright timeout message pattern (fallback)", () => {
    const err = new Error("page.click: Timeout 30000ms exceeded.");
    expect(err.name).toBe("Error");
    expect(isPlaywrightTimeoutError(err)).toBe(true);
  });

  test("rejects ordinary errors", () => {
    expect(isPlaywrightTimeoutError(new Error("element is not visible"))).toBe(false);
    expect(isPlaywrightTimeoutError(new Error("Timeout exceeded"))).toBe(false);
  });

  test("rejects non-Error values (guard preserved from the inline check)", () => {
    // A serialized cross-process error arrives as a plain object, not an
    // Error instance — the instanceof Error guard (present before the
    // adapter extraction) keeps those out, exactly as before.
    expect(
      isPlaywrightTimeoutError({ name: "TimeoutError", message: "Timeout 5ms exceeded" }),
    ).toBe(false);
    expect(isPlaywrightTimeoutError("Timeout 5000ms exceeded")).toBe(false);
    expect(isPlaywrightTimeoutError(null)).toBe(false);
    expect(isPlaywrightTimeoutError(undefined)).toBe(false);
  });
});
