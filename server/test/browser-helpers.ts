/**
 * Test helpers for the POC browser feature: a fake navigator control API
 * server. The egress data path (navigator ingress + exclave dialer) is
 * exercised by the navigator/clients unit tests and the compose e2e suite
 * (e2e/browser.e2e.ts); the Hub-side tests only need the control plane.
 */

/**
 * Fake navigator control API: same routes and auth as the real navigator
 * (navigator/src/control-api.ts), but scriptable and recording every
 * request body for assertions. `failHealth` flips /health to 500.
 */
export interface FakeNavigator {
  url: string;
  port: number;
  requests: Array<{ method: string; path: string; body: unknown }>;
  fillBodies: Array<Record<string, unknown>>;
  openBodies: Array<Record<string, unknown>>;
  closeCalls: string[];
  failHealth: boolean;
  /**
   * When set, POST /sessions waits on this promise before answering (the
   * session is already registered in the fake). Tests use it to hold an
   * open in flight while a teardown/timeout fires.
   */
  openGate: Promise<void> | null;
  /**
   * When set, the navigate route answers 500 {error: <code>} instead of
   * succeeding (structured navigator error-code mapping tests).
   */
  failNavigateCode: string | null;
  /**
   * When set, the screenshot route answers 500 {error: <code>} instead of
   * succeeding (structured navigator error-code mapping tests, e.g.
   * screenshot_blocked_sensitive).
   */
  failScreenshotCode: string | null;
  /**
   * When true, the screenshot-artifact route answers 200 with a malformed
   * artifact descriptor (bad artifactId) instead of a valid one (client-side
   * DTO validation / malformed_response mapping tests).
   */
  malformedArtifact: boolean;
  /**
   * When set, the close route answers 500 without recording the call
   * (fail-closed teardown tests: the local teardown must not depend on the
   * navigator close succeeding).
   */
  failClose: boolean;
  /** Per-session live URL, set by navigate and returned by the url route. */
  sessionUrls: Map<string, string>;
  /**
   * Challenge state the navigate/snapshot routes answer with. Null (the
   * default) answers the clean state {detected: false, kind: null}.
   */
  challengeState: { detected: boolean; kind: string | null } | null;
  /**
   * Extra fields the act route merges into its answer (post-action state).
   * Null (the default) answers the current URL, "Fake Title", urlChanged false.
   */
  actResult: { url?: string; title?: string | null; urlChanged?: boolean } | null;
  /**
   * Outcome the fill-secret route answers when nothing was filled.
   * Null (the default) answers status "no_form".
   */
  fillOutcome: { status: string; challenge?: { detected: boolean; kind: string | null } } | null;
  /**
   * Override for the filled list the fill-secret route answers (default:
   * computed from the request body's username/password fields).
   */
  fillFilled: string[] | null;
  stop: () => Promise<void>;
}

export async function startFakeNavigator(token: string): Promise<FakeNavigator> {
  const requests: FakeNavigator["requests"] = [];
  const fillBodies: Array<Record<string, unknown>> = [];
  const openBodies: Array<Record<string, unknown>> = [];
  const closeCalls: string[] = [];
  const state = {
    failHealth: false,
    openGate: null as Promise<void> | null,
    failNavigateCode: null as string | null,
    failScreenshotCode: null as string | null,
    malformedArtifact: false,
    failClose: false,
    challengeState: null as { detected: boolean; kind: string | null } | null,
    actResult: null as { url?: string; title?: string | null; urlChanged?: boolean } | null,
    fillOutcome: null as {
      status: string;
      challenge?: { detected: boolean; kind: string | null };
    } | null,
    fillFilled: null as string[] | null,
  };
  const sessions = new Set<string>();
  const sessionUrls = new Map<string, string>();

  const server = Bun.serve({
    port: 0,
    hostname: "127.0.0.1",
    async fetch(req) {
      const url = new URL(req.url);
      const auth = req.headers.get("authorization");
      if (auth !== `Bearer ${token}`) {
        return Response.json({ error: "unauthorized" }, { status: 401 });
      }
      let body: unknown;
      if (req.method === "POST") {
        try {
          body = await req.json();
        } catch {
          body = undefined;
        }
      }
      requests.push({ method: req.method, path: url.pathname, body });
      if (url.pathname === "/health") {
        if (state.failHealth) return Response.json({ error: "down" }, { status: 500 });
        return Response.json({ ok: true, sessions: sessions.size, version: "fake-0.1" });
      }
      if (url.pathname === "/admin/revoke-stale" && req.method === "POST") {
        // Hub-startup stale-session revoke — record and answer success.
        return Response.json({ ok: true, revoked: 0 });
      }
      if (url.pathname === "/sessions" && req.method === "POST") {
        const b = body as Record<string, unknown>;
        openBodies.push(b);
        const sid = String(b.sessionId);
        sessions.add(sid);
        sessionUrls.set(sid, "about:blank");
        // Test seam: hold the open response while the session is already
        // registered, so tests can fire a teardown/timeout mid-open.
        const gate = state.openGate;
        if (gate !== null) await gate;
        return Response.json({ ok: true, sessionId: b.sessionId }, { status: 201 });
      }
      const m =
        /^\/sessions\/([^/]+)\/(navigate|snapshot|act|fill-secret|screenshot|screenshot-artifact|close|url)$/.exec(
          url.pathname,
        );
      if (m) {
        const [, sessionId, action] = m;
        if (sessionId === undefined || action === undefined || !sessions.has(sessionId)) {
          return Response.json({ error: "unknown_session" }, { status: 404 });
        }
        switch (action) {
          case "navigate": {
            if (state.failNavigateCode !== null) {
              return Response.json(
                { error: state.failNavigateCode, message: "navigation blocked by egress policy" },
                { status: 500 },
              );
            }
            const targetUrl = (body as { url?: string })?.url ?? "";
            sessionUrls.set(sessionId, targetUrl);
            return Response.json({
              ok: true,
              url: targetUrl,
              title: "Fake Title",
              challenge: state.challengeState ?? { detected: false, kind: null },
            });
          }
          case "url":
            return Response.json({
              ok: true,
              url: sessionUrls.get(sessionId) ?? "about:blank",
            });
          case "snapshot":
            return Response.json({
              ok: true,
              snapshot: '- heading "Fake"\n- textbox "user" [ref=e1]',
              challenge: state.challengeState ?? { detected: false, kind: null },
            });
          case "act":
            return Response.json({
              ok: true,
              url: sessionUrls.get(sessionId) ?? "about:blank",
              title: "Fake Title",
              urlChanged: false,
              ...(state.actResult ?? {}),
            });
          case "fill-secret": {
            fillBodies.push(body as Record<string, unknown>);
            const b = body as Record<string, unknown>;
            const filled: string[] =
              state.fillFilled ??
              (() => {
                const list: string[] = [];
                if (typeof b.username === "string") list.push("username");
                if (typeof b.password === "string") list.push("password");
                return list;
              })();
            const outcome = state.fillOutcome;
            return Response.json({
              ok: true,
              filled,
              status: filled.length > 0 ? "filled" : (outcome?.status ?? "no_form"),
              ...(filled.length === 0 && outcome?.challenge !== undefined
                ? { challenge: outcome.challenge }
                : {}),
            });
          }
          case "screenshot":
            if (state.failScreenshotCode !== null) {
              return Response.json(
                {
                  error: state.failScreenshotCode,
                  message: "screenshot withheld: a filled password is visible in plain text",
                },
                { status: 500 },
              );
            }
            return Response.json({
              ok: true,
              imageBase64: Buffer.from("fake-jpeg").toString("base64"),
              mimeType: "image/jpeg",
            });
          case "screenshot-artifact":
            if (state.failScreenshotCode !== null) {
              return Response.json(
                {
                  error: state.failScreenshotCode,
                  message: "screenshot withheld: a filled password is visible in plain text",
                },
                { status: 500 },
              );
            }
            if (state.malformedArtifact) {
              // Well-formed envelope, malformed descriptor (bad id shape).
              return Response.json({
                ok: true,
                artifact: {
                  artifactId: "not-a-valid-id",
                  mimeType: "image/jpeg",
                  byteLength: 9,
                  sha256: "b".repeat(64),
                  expiresAt: Date.now() + 300_000,
                },
              });
            }
            return Response.json({
              ok: true,
              artifact: {
                artifactId: "a".repeat(32),
                mimeType: "image/jpeg",
                byteLength: 9,
                sha256: "b".repeat(64),
                expiresAt: Date.now() + 300_000,
              },
            });
          case "close":
            if (state.failClose) return Response.json({ error: "down" }, { status: 500 });
            closeCalls.push(sessionId);
            sessions.delete(sessionId);
            sessionUrls.delete(sessionId);
            return Response.json({ ok: true });
        }
      }
      return Response.json({ error: "not_found" }, { status: 404 });
    },
  });

  return {
    url: `http://127.0.0.1:${server.port}`,
    port: server.port ?? 0,
    requests,
    fillBodies,
    openBodies,
    closeCalls,
    sessionUrls,
    get failHealth() {
      return state.failHealth;
    },
    set failHealth(v: boolean) {
      state.failHealth = v;
    },
    get openGate() {
      return state.openGate;
    },
    set openGate(v: Promise<void> | null) {
      state.openGate = v;
    },
    get failNavigateCode() {
      return state.failNavigateCode;
    },
    set failNavigateCode(v: string | null) {
      state.failNavigateCode = v;
    },
    get failScreenshotCode() {
      return state.failScreenshotCode;
    },
    set failScreenshotCode(v: string | null) {
      state.failScreenshotCode = v;
    },
    get malformedArtifact() {
      return state.malformedArtifact;
    },
    set malformedArtifact(v: boolean) {
      state.malformedArtifact = v;
    },
    get failClose() {
      return state.failClose;
    },
    set failClose(v: boolean) {
      state.failClose = v;
    },
    get challengeState() {
      return state.challengeState;
    },
    set challengeState(v: { detected: boolean; kind: string | null } | null) {
      state.challengeState = v;
    },
    get actResult() {
      return state.actResult;
    },
    set actResult(v: { url?: string; title?: string | null; urlChanged?: boolean } | null) {
      state.actResult = v;
    },
    get fillOutcome() {
      return state.fillOutcome;
    },
    set fillOutcome(v: {
      status: string;
      challenge?: { detected: boolean; kind: string | null };
    } | null,) {
      state.fillOutcome = v;
    },
    get fillFilled() {
      return state.fillFilled;
    },
    set fillFilled(v: string[] | null) {
      state.fillFilled = v;
    },
    stop: async () => {
      await server.stop(true);
    },
  };
}
