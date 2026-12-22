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
   * When set, the close route answers 500 without recording the call
   * (fail-closed teardown tests: the local teardown must not depend on the
   * navigator close succeeding).
   */
  failClose: boolean;
  /** Per-session live URL, set by navigate and returned by the url route. */
  sessionUrls: Map<string, string>;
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
    failClose: false,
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
        // R5: Hub-startup stale-session revoke — record and answer success.
        return Response.json({ ok: true, revoked: 0 });
      }
      if (url.pathname === "/sessions" && req.method === "POST") {
        const b = body as Record<string, unknown>;
        openBodies.push(b);
        const sid = String(b.sessionId);
        sessions.add(sid);
        sessionUrls.set(sid, "about:blank");
        // R3 test seam: hold the open response while the session is already
        // registered, so tests can fire a teardown/timeout mid-open.
        const gate = state.openGate;
        if (gate !== null) await gate;
        return Response.json({ ok: true, sessionId: b.sessionId }, { status: 201 });
      }
      const m =
        /^\/sessions\/([^/]+)\/(navigate|snapshot|act|fill-secret|screenshot|close|url)$/.exec(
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
            });
          case "act":
            return Response.json({ ok: true });
          case "fill-secret": {
            fillBodies.push(body as Record<string, unknown>);
            const b = body as Record<string, unknown>;
            const filled: string[] = [];
            if (typeof b.username === "string") filled.push("username");
            if (typeof b.password === "string") filled.push("password");
            return Response.json({ ok: true, filled });
          }
          case "screenshot":
            return Response.json({
              ok: true,
              imageBase64: Buffer.from("fake-jpeg").toString("base64"),
              mimeType: "image/jpeg",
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
    get failClose() {
      return state.failClose;
    },
    set failClose(v: boolean) {
      state.failClose = v;
    },
    stop: async () => {
      await server.stop(true);
    },
  };
}
