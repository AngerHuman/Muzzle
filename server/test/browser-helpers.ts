/**
 * Test helpers for the POC browser feature: a fake navigator control API
 * server. The egress data path (navigator ingress + exclave dialer) is
 * exercised by the navigator/clients unit tests and the compose e2e suite
 * (e2e/browser.e2e.ts); the Hub-side tests only need the control plane.
 */
import { createHash, randomBytes } from "node:crypto";
import {
  type DownloadArtifactDescriptor,
  type MediaArtifactDescriptor,
  mediaContentRange,
  mediaUnsatisfiableContentRange,
  resolveMediaRange,
} from "@muzzle/protocol/egress-policy";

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
  actBodies: Array<Record<string, unknown>>;
  /** Bodies the navigate route received (SpeedUp Phase 2 option pass-through). */
  navigateBodies: Array<Record<string, unknown>>;
  /** 0.9.19: bodies the reload route received (option pass-through). */
  reloadBodies: Array<Record<string, unknown>>;
  closeCalls: string[];
  failHealth: boolean;
  /**
   * Phase 1: when set, the close route answers {ok:true, recording:<descriptor>}
   * (a closed-session recording the Hub relays and the ops pass through).
   */
  closeRecording: MediaArtifactDescriptor | null;
  /**
   * Phase 1: store one artifact served by the fake's
   * GET /sessions/:id/artifacts/:artifactId route (Range-aware).
   */
  putArtifact(sessionId: string, mimeType: string, data: Buffer): MediaArtifactDescriptor;
  /**
   * Phase 1 review tests: when set, the artifact route answers this status
   * with a distinctive JSON body (asserts the Hub never relays raw upstream
   * error bodies).
   */
  artifactStatusOverride: number | null;
  /**
   * Phase 1 review tests: when true, the artifact route answers 200 with
   * framing headers but a body stream that never produces a chunk (asserts
   * the relay deadline stays armed until the body settles). When the
   * upstream body is cancelled, artifactStreamCancelled flips to true.
   */
  artifactStall: boolean;
  artifactStreamCancelled: boolean;
  /**
   * When set, POST /sessions waits on this promise before answering (the
   * session is already registered in the fake). Tests use it to hold an
   * open in flight while a teardown/timeout fires.
   */
  openGate: Promise<void> | null;
  /**
   * When set, the close route waits on this promise before answering (the
   * close is already recorded). Tests use it to hold a close in flight while
   * a concurrent open fires — the profile lock must be held until the
   * navigator close (and its profile commit) completes.
   */
  closeGate: Promise<void> | null;
  /**
   * When set, the navigate route answers 500 {error: <code>} instead of
   * succeeding (structured navigator error-code mapping tests).
   */
  failNavigateCode: string | null;
  /**
   * 0.9.19: when set, the reload route answers 500 {error: <code>} instead
   * of succeeding (structured navigator error-code mapping tests, e.g.
   * reload_timeout / reload_failed).
   */
  failReloadCode: string | null;
  /**
   * 0.9.19: when set, the reload route answers 200 with this body instead
   * of the well-formed default (final-URL policy / malformed answer tests).
   */
  reloadAnswer: Record<string, unknown> | null;
  /**
   * When set, the snapshot route answers 500 {error: <code>} instead of
   * succeeding (structured navigator error-code mapping tests, e.g.
   * snapshot_too_large).
   */
  failSnapshotCode: string | null;
  /**
   * When set, the act route answers 500 {error: <code>} instead of
   * succeeding (structured navigator error-code mapping tests, e.g.
   * click_at_out_of_viewport).
   */
  failActCode: string | null;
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
   * F14 tests: when set, the screenshot-artifact route answers 200 with
   * this body instead of the well-formed default (strict descriptor
   * unknown-key / ok-normalization tests).
   */
  screenshotArtifactAnswer: Record<string, unknown> | null;
  /**
   * When set, the close route answers 500 without recording the call
   * (fail-closed teardown tests: the local teardown must not depend on the
   * navigator close succeeding).
   */
  failClose: boolean;
  /**
   * Phase 1 persistent profiles: the profileStatus the open route answers
   * (null = absent, the pre-profile answer shape).
   */
  openProfileStatus: "created" | "restored" | null;
  /** Phase 1: every close request body (carries saveProfile). */
  closeBodies: Array<Record<string, unknown>>;
  /** Phase 1: when true, the close route answers profileSaved: true. */
  closeProfileSaved: boolean;
  /** Phase 1: profile ids the DELETE /profiles/:id route received. */
  deletedProfiles: string[];
  /** Phase 1: keepProfileIds lists the POST /admin/gc-profiles route received. */
  gcKeepLists: string[][];
  /** Phase 1: the removed count the gc-profiles route answers. */
  gcRemoved: number;
  /**
   * Phase 1: when set, the open route answers 500 {error: <code>} instead of
   * succeeding (structured navigator error-code mapping tests, e.g.
   * profile_unrestorable / profile_storage_disabled).
   */
  failOpenCode: string | null;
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
   * SpeedUp Phase 2 fields (ok/actions/stoppedReason/snapshot/snapshotOmitted)
   * ride along for the batch pass-through tests.
   */
  actResult: Record<string, unknown> | null;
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
  /**
   * F06/F14 tests: when set, /health answers 200 with this body instead of
   * the well-formed default (ok=false / malformed answer tests).
   */
  healthAnswer: Record<string, unknown> | null;
  /**
   * F14 tests: when set, the navigate route answers 200 with this body
   * instead of the well-formed default (malformed answer tests).
   */
  navigateAnswer: Record<string, unknown> | null;
  /**
   * F14 tests: when set, the open route answers 200 with this body instead
   * of the well-formed default (malformed answer / version-skew tests).
   */
  openAnswer: Record<string, unknown> | null;
  /**
   * F14 tests: when set, the act route answers 200 with this body instead
   * of the well-formed default (malformed answer / version-skew tests).
   */
  actAnswer: Record<string, unknown> | null;
  /**
   * F14 tests: when set, the snapshot route answers 200 with this body
   * instead of the well-formed default (malformed answer / version-skew
   * tests).
   */
  snapshotAnswer: Record<string, unknown> | null;
  /**
   * F14 tests: when set, the close route answers 200 with this body instead
   * of the well-formed default (malformed answer / version-skew tests).
   */
  closeAnswer: Record<string, unknown> | null;
  /**
   * Navigator file download support: the descriptors the downloads route
   * answers (default: an empty list).
   */
  downloadsList: DownloadArtifactDescriptor[];
  /**
   * Navigator file download support: when set, the downloads route answers
   * 500 {error: <code>} instead of succeeding (structured navigator
   * error-code mapping tests, e.g. download_failed).
   */
  failDownloadsCode: string | null;
  /**
   * HITP Phase 1 PR 3: every takeover-state request body the fake received
   * ({ sessionId, active }).
   */
  takeoverStateBodies: Array<{ sessionId: string; active: boolean }>;
  /**
   * HITP Phase 1 PR 3: when set, the takeover-state route answers
   * 500 {error: <code>} instead of succeeding (claim fail-closed tests).
   */
  failTakeoverStateCode: string | null;
  /**
   * HITP Phase 1 PR 3: when set, the takeover-state route waits on this
   * promise before answering (the state change is already recorded). Tests
   * use it to hold a claim's navigator call in flight while a concurrent
   * close/cancel/request fires.
   */
  takeoverStateGate: Promise<void> | null;
  /**
   * HITP Phase 1 PR 4: every live-frame request the fake received
   * ({ sessionId, quality?, lastSha256? }).
   */
  liveFrameBodies: Array<{ sessionId: string; quality?: number; lastSha256?: string }>;
  /**
   * HITP Phase 1 PR 4: the live-frame answer mode — "frame" (binary JPEG +
   * X-Frame-* headers), "unchanged" (JSON when the request's lastSha256
   * matches the frame digest, else a frame) or "suppressed" (JSON reason,
   * zero pixel bytes).
   */
  liveFrameMode: "frame" | "unchanged" | "suppressed";
  /**
   * HITP Phase 1 PR 4: the frame digest override (null derives the sha256
   * from the current liveFrameJpeg bytes at request time).
   */
  liveFrameSha256: string | null;
  /** HITP Phase 1 PR 4: the frame dimensions the fake answers (CSS px). */
  liveFrameWidth: number;
  liveFrameHeight: number;
  /** HITP Phase 1 PR 4: the JPEG bytes the fake answers. */
  liveFrameJpeg: Uint8Array;
  /** HITP Phase 1 PR 4: the suppressed reason (default "sensitive"). */
  liveFrameSuppressedReason: string;
  /** HITP Phase 1 PR 4: every operator-input event the fake received. */
  operatorInputBodies: Array<{ sessionId: string; event: Record<string, unknown> }>;
  /**
   * HITP Phase 1 PR 4: when set, the operator-input route answers
   * 422 {error: <code>} instead of succeeding (shortcut_blocked tests).
   */
  failOperatorInputCode: string | null;
  stop: () => Promise<void>;
}

export async function startFakeNavigator(token: string): Promise<FakeNavigator> {
  const requests: FakeNavigator["requests"] = [];
  const fillBodies: Array<Record<string, unknown>> = [];
  const openBodies: Array<Record<string, unknown>> = [];
  const actBodies: Array<Record<string, unknown>> = [];
  const navigateBodies: Array<Record<string, unknown>> = [];
  const reloadBodies: Array<Record<string, unknown>> = [];
  const closeCalls: string[] = [];
  const artifactIndex = new Map<
    string,
    { sessionId: string; mimeType: string; data: Buffer; descriptor: MediaArtifactDescriptor }
  >();
  const state = {
    failHealth: false,
    openGate: null as Promise<void> | null,
    closeGate: null as Promise<void> | null,
    failNavigateCode: null as string | null,
    failReloadCode: null as string | null,
    reloadAnswer: null as Record<string, unknown> | null,
    failSnapshotCode: null as string | null,
    failActCode: null as string | null,
    failScreenshotCode: null as string | null,
    malformedArtifact: false,
    screenshotArtifactAnswer: null as Record<string, unknown> | null,
    failClose: false,
    closeRecording: null as MediaArtifactDescriptor | null,
    challengeState: null as { detected: boolean; kind: string | null } | null,
    actResult: null as Record<string, unknown> | null,
    fillOutcome: null as {
      status: string;
      challenge?: { detected: boolean; kind: string | null };
    } | null,
    fillFilled: null as string[] | null,
    healthAnswer: null as Record<string, unknown> | null,
    navigateAnswer: null as Record<string, unknown> | null,
    openAnswer: null as Record<string, unknown> | null,
    actAnswer: null as Record<string, unknown> | null,
    snapshotAnswer: null as Record<string, unknown> | null,
    closeAnswer: null as Record<string, unknown> | null,
    downloadsList: [] as DownloadArtifactDescriptor[],
    failDownloadsCode: null as string | null,
    failTakeoverStateCode: null as string | null,
    takeoverStateGate: null as Promise<void> | null,
    liveFrameMode: "frame" as "frame" | "unchanged" | "suppressed",
    liveFrameSha256: null as string | null,
    liveFrameWidth: 800,
    liveFrameHeight: 600,
    liveFrameJpeg: Buffer.from("fake-jpeg-frame") as Uint8Array,
    liveFrameSuppressedReason: "sensitive",
    failOperatorInputCode: null as string | null,
    artifactStatusOverride: null as number | null,
    artifactStall: false,
    artifactStreamCancelled: false,
    openProfileStatus: null as "created" | "restored" | null,
    closeProfileSaved: false,
    gcRemoved: 0,
    failOpenCode: null as string | null,
  };
  const closeBodies: Array<Record<string, unknown>> = [];
  const deletedProfiles: string[] = [];
  const gcKeepLists: string[][] = [];
  const takeoverStateBodies: Array<{ sessionId: string; active: boolean }> = [];
  const liveFrameBodies: Array<{ sessionId: string; quality?: number; lastSha256?: string }> = [];
  const operatorInputBodies: Array<{ sessionId: string; event: Record<string, unknown> }> = [];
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
        if (state.healthAnswer !== null) return Response.json(state.healthAnswer);
        return Response.json({ ok: true, sessions: sessions.size, version: "fake-0.1" });
      }
      // Phase 1: GET /sessions/:id/artifacts/:artifactId — Range-aware artifact
      // route (the Hub relay proxies this). The artifact binding is by
      // (sessionId, artifactId); closed sessions stay servable so the
      // post-close recording window can be exercised.
      const artifactMatch = /^\/sessions\/([^/]+)\/artifacts\/([^/]+)$/.exec(url.pathname);
      if (artifactMatch !== null && req.method === "GET") {
        // Review-test seams: raw status override / stalled body.
        if (state.artifactStatusOverride !== null) {
          return Response.json(
            { error: "upstream_error", detail: "LEAK-MARKER-7f3a" },
            { status: state.artifactStatusOverride },
          );
        }
        if (state.artifactStall) {
          state.artifactStreamCancelled = false;
          const stream = new ReadableStream<Uint8Array>({
            start() {
              // never enqueue — the body stalls after the headers
            },
            cancel() {
              state.artifactStreamCancelled = true;
            },
          });
          return new Response(stream, {
            status: 200,
            headers: {
              "content-type": "video/webm",
              "content-length": "1048576",
              "accept-ranges": "bytes",
            },
          });
        }
        const [, artifactSessionId, artifactId] = artifactMatch;
        const entry = artifactId === undefined ? undefined : artifactIndex.get(artifactId);
        if (
          artifactSessionId === undefined ||
          entry === undefined ||
          entry.sessionId !== artifactSessionId
        ) {
          return Response.json({ error: "not_found" }, { status: 404 });
        }
        const resolution = resolveMediaRange(req.headers.get("range"), entry.data.length);
        if (resolution.kind === "syntax") {
          return Response.json({ error: "bad_request" }, { status: 400 });
        }
        if (resolution.kind !== "none" && resolution.kind !== "range") {
          // multi / unsatisfiable — 416 with an unsatisfiable Content-Range
          return new Response(null, {
            status: 416,
            headers: {
              "content-range": mediaUnsatisfiableContentRange(entry.data.length),
              "accept-ranges": "bytes",
            },
          });
        }
        const headers = new Headers({
          "content-type": entry.mimeType,
          "accept-ranges": "bytes",
          "x-content-type-options": "nosniff",
          "cache-control": "no-store",
        });
        if (resolution.kind === "range") {
          headers.set(
            "content-range",
            mediaContentRange(resolution.start, resolution.end, entry.data.length),
          );
          headers.set("content-length", String(resolution.end - resolution.start + 1));
          return new Response(entry.data.subarray(resolution.start, resolution.end + 1), {
            status: 206,
            headers,
          });
        }
        headers.set("content-length", String(entry.data.length));
        return new Response(entry.data, { status: 200, headers });
      }
      if (url.pathname === "/admin/revoke-stale" && req.method === "POST") {
        // Hub-startup stale-session revoke — record and answer success.
        return Response.json({ ok: true, revoked: 0 });
      }
      // Phase 1: Hub startup orphan GC for saved profiles.
      if (url.pathname === "/admin/gc-profiles" && req.method === "POST") {
        const b = body as { keepProfileIds?: string[] };
        gcKeepLists.push([...(b.keepProfileIds ?? [])]);
        return Response.json({ ok: true, removed: state.gcRemoved });
      }
      // Phase 1: Hub-driven saved-profile delete.
      const profileMatch = /^\/profiles\/([^/]+)$/.exec(url.pathname);
      if (profileMatch !== null && req.method === "DELETE") {
        const profileId = profileMatch[1];
        if (profileId !== undefined) deletedProfiles.push(profileId);
        return Response.json({ ok: true, deleted: true });
      }
      if (url.pathname === "/sessions" && req.method === "POST") {
        const b = body as Record<string, unknown>;
        openBodies.push(b);
        if (state.failOpenCode !== null) {
          return Response.json(
            { error: state.failOpenCode, message: "open refused" },
            { status: 500 },
          );
        }
        const sid = String(b.sessionId);
        sessions.add(sid);
        sessionUrls.set(sid, "about:blank");
        // Test seam: hold the open response while the session is already
        // registered, so tests can fire a teardown/timeout mid-open.
        const gate = state.openGate;
        if (gate !== null) await gate;
        // F14 test seam: full answer override (malformed / version-skew).
        if (state.openAnswer !== null) return Response.json(state.openAnswer);
        return Response.json(
          {
            ok: true,
            sessionId: b.sessionId,
            ...(state.openProfileStatus !== null ? { profileStatus: state.openProfileStatus } : {}),
          },
          { status: 201 },
        );
      }
      const m =
        /^\/sessions\/([^/]+)\/(navigate|reload|snapshot|act|fill-secret|screenshot|screenshot-artifact|downloads|close|url|takeover-state|live-frame|operator-input)$/.exec(
          url.pathname,
        );
      if (m) {
        const [, sessionId, action] = m;
        if (sessionId === undefined || action === undefined || !sessions.has(sessionId)) {
          return Response.json({ error: "unknown_session" }, { status: 404 });
        }
        switch (action) {
          case "navigate": {
            navigateBodies.push(body as Record<string, unknown>);
            if (state.navigateAnswer !== null) return Response.json(state.navigateAnswer);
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
          case "reload": {
            // 0.9.19: reload answers the post-reload page state — the
            // session's current URL (tests set it via navigate or directly
            // on sessionUrls), the same NavigateResult shape as navigate.
            reloadBodies.push(body as Record<string, unknown>);
            if (state.reloadAnswer !== null) return Response.json(state.reloadAnswer);
            if (state.failReloadCode !== null) {
              return Response.json(
                { error: state.failReloadCode, message: "reload failed" },
                { status: 500 },
              );
            }
            return Response.json({
              ok: true,
              url: sessionUrls.get(sessionId) ?? "about:blank",
              title: "Fake Title",
              challenge: state.challengeState ?? { detected: false, kind: null },
            });
          }
          case "snapshot":
            if (state.failSnapshotCode !== null) {
              return Response.json(
                { error: state.failSnapshotCode, message: "snapshot failed" },
                { status: 500 },
              );
            }
            // F14 test seam: full answer override (malformed / version-skew).
            if (state.snapshotAnswer !== null) return Response.json(state.snapshotAnswer);
            return Response.json({
              ok: true,
              snapshot: '- heading "Fake"\n- textbox "user" [ref=e1]',
              challenge: state.challengeState ?? { detected: false, kind: null },
            });
          case "act":
            if (state.failActCode !== null) {
              return Response.json(
                { error: state.failActCode, message: "action failed" },
                { status: 500 },
              );
            }
            actBodies.push(body as Record<string, unknown>);
            // F14 test seam: full answer override (malformed / version-skew).
            if (state.actAnswer !== null) return Response.json(state.actAnswer);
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
            if (state.screenshotArtifactAnswer !== null) {
              return Response.json(state.screenshotArtifactAnswer);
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
          case "downloads":
            if (state.failDownloadsCode !== null) {
              return Response.json(
                { error: state.failDownloadsCode, message: "downloads failed" },
                { status: 500 },
              );
            }
            return Response.json({ ok: true, downloads: state.downloadsList });
          case "close":
            if (state.failClose) return Response.json({ error: "down" }, { status: 500 });
            closeCalls.push(sessionId);
            closeBodies.push((body ?? {}) as Record<string, unknown>);
            sessions.delete(sessionId);
            sessionUrls.delete(sessionId);
            // Test seam: hold the close response (the profile commit happens
            // on the navigator side before this answer) while a concurrent
            // open fires.
            {
              const gate = state.closeGate;
              if (gate !== null) await gate;
            }
            // F14 test seam: full answer override (malformed / version-skew).
            if (state.closeAnswer !== null) return Response.json(state.closeAnswer);
            return Response.json({
              ok: true,
              ...(state.closeRecording !== null ? { recording: state.closeRecording } : {}),
              ...(state.closeProfileSaved ? { profileSaved: true } : {}),
            });
          case "takeover-state": {
            // HITP Phase 1 PR 2/3: the fake records the requested state and
            // answers the echo shape the real navigator answers.
            const b = (body ?? {}) as { active?: boolean };
            takeoverStateBodies.push({ sessionId, active: b.active === true });
            if (state.failTakeoverStateCode !== null) {
              return Response.json(
                { error: state.failTakeoverStateCode, message: "takeover-state refused" },
                { status: 500 },
              );
            }
            // Test seam: hold the answer while the state change is already
            // recorded (claim-await race tests).
            {
              const gate = state.takeoverStateGate;
              if (gate !== null) await gate;
            }
            return Response.json({ ok: true, active: b.active === true });
          }
          case "live-frame": {
            // HITP Phase 1 PR 4: the fake answers the three live-frame shapes
            // (binary JPEG + X-Frame-* headers, unchanged JSON, suppressed
            // JSON) per the configured mode. Pixel bytes never appear in any
            // log — only the recorded request metadata above.
            const b = (body ?? {}) as { quality?: number; lastSha256?: string };
            liveFrameBodies.push({
              sessionId,
              ...(b.quality !== undefined ? { quality: b.quality } : {}),
              ...(b.lastSha256 !== undefined ? { lastSha256: b.lastSha256 } : {}),
            });
            const jpeg = state.liveFrameJpeg;
            const sha256 = state.liveFrameSha256 ?? createHash("sha256").update(jpeg).digest("hex");
            if (state.liveFrameMode === "suppressed") {
              return Response.json({
                kind: "suppressed",
                reason: state.liveFrameSuppressedReason,
              });
            }
            if (state.liveFrameMode === "unchanged" && b.lastSha256 === sha256) {
              return Response.json({
                kind: "unchanged",
                sha256,
                width: state.liveFrameWidth,
                height: state.liveFrameHeight,
              });
            }
            return new Response(jpeg, {
              status: 200,
              headers: {
                "content-type": "image/jpeg",
                "content-length": String(jpeg.length),
                "cache-control": "no-store",
                "x-frame-sha256": sha256,
                "x-frame-width": String(state.liveFrameWidth),
                "x-frame-height": String(state.liveFrameHeight),
              },
            });
          }
          case "operator-input": {
            // HITP Phase 1 PR 4: the fake records the event and answers
            // { ok: true }, or the configured structured refusal.
            operatorInputBodies.push({
              sessionId,
              event: (body ?? {}) as Record<string, unknown>,
            });
            if (state.failOperatorInputCode !== null) {
              return Response.json(
                { error: state.failOperatorInputCode, message: "operator input refused" },
                { status: 422 },
              );
            }
            return Response.json({ ok: true });
          }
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
    actBodies,
    navigateBodies,
    reloadBodies,
    closeCalls,
    closeBodies,
    deletedProfiles,
    gcKeepLists,
    sessionUrls,
    get openProfileStatus() {
      return state.openProfileStatus;
    },
    set openProfileStatus(v: "created" | "restored" | null) {
      state.openProfileStatus = v;
    },
    get closeProfileSaved() {
      return state.closeProfileSaved;
    },
    set closeProfileSaved(v: boolean) {
      state.closeProfileSaved = v;
    },
    get gcRemoved() {
      return state.gcRemoved;
    },
    set gcRemoved(v: number) {
      state.gcRemoved = v;
    },
    get failOpenCode() {
      return state.failOpenCode;
    },
    set failOpenCode(v: string | null) {
      state.failOpenCode = v;
    },
    get failHealth() {
      return state.failHealth;
    },
    set failHealth(v: boolean) {
      state.failHealth = v;
    },
    get healthAnswer() {
      return state.healthAnswer;
    },
    set healthAnswer(v: Record<string, unknown> | null) {
      state.healthAnswer = v;
    },
    get navigateAnswer() {
      return state.navigateAnswer;
    },
    set navigateAnswer(v: Record<string, unknown> | null) {
      state.navigateAnswer = v;
    },
    get openAnswer() {
      return state.openAnswer;
    },
    set openAnswer(v: Record<string, unknown> | null) {
      state.openAnswer = v;
    },
    get actAnswer() {
      return state.actAnswer;
    },
    set actAnswer(v: Record<string, unknown> | null) {
      state.actAnswer = v;
    },
    get snapshotAnswer() {
      return state.snapshotAnswer;
    },
    set snapshotAnswer(v: Record<string, unknown> | null) {
      state.snapshotAnswer = v;
    },
    get closeAnswer() {
      return state.closeAnswer;
    },
    set closeAnswer(v: Record<string, unknown> | null) {
      state.closeAnswer = v;
    },
    get downloadsList() {
      return state.downloadsList;
    },
    set downloadsList(v: DownloadArtifactDescriptor[]) {
      state.downloadsList = v;
    },
    get failDownloadsCode() {
      return state.failDownloadsCode;
    },
    set failDownloadsCode(v: string | null) {
      state.failDownloadsCode = v;
    },
    takeoverStateBodies,
    get failTakeoverStateCode() {
      return state.failTakeoverStateCode;
    },
    set failTakeoverStateCode(v: string | null) {
      state.failTakeoverStateCode = v;
    },
    get takeoverStateGate() {
      return state.takeoverStateGate;
    },
    set takeoverStateGate(v: Promise<void> | null) {
      state.takeoverStateGate = v;
    },
    liveFrameBodies,
    get liveFrameMode() {
      return state.liveFrameMode;
    },
    set liveFrameMode(v: "frame" | "unchanged" | "suppressed") {
      state.liveFrameMode = v;
    },
    get liveFrameSha256() {
      return state.liveFrameSha256;
    },
    set liveFrameSha256(v: string | null) {
      state.liveFrameSha256 = v;
    },
    get liveFrameWidth() {
      return state.liveFrameWidth;
    },
    set liveFrameWidth(v: number) {
      state.liveFrameWidth = v;
    },
    get liveFrameHeight() {
      return state.liveFrameHeight;
    },
    set liveFrameHeight(v: number) {
      state.liveFrameHeight = v;
    },
    get liveFrameJpeg() {
      return state.liveFrameJpeg;
    },
    set liveFrameJpeg(v: Uint8Array) {
      state.liveFrameJpeg = v;
    },
    get liveFrameSuppressedReason() {
      return state.liveFrameSuppressedReason;
    },
    set liveFrameSuppressedReason(v: string) {
      state.liveFrameSuppressedReason = v;
    },
    operatorInputBodies,
    get failOperatorInputCode() {
      return state.failOperatorInputCode;
    },
    set failOperatorInputCode(v: string | null) {
      state.failOperatorInputCode = v;
    },
    get closeRecording() {
      return state.closeRecording;
    },
    set closeRecording(v: MediaArtifactDescriptor | null) {
      state.closeRecording = v;
    },
    putArtifact(sessionId: string, mimeType: string, data: Buffer): MediaArtifactDescriptor {
      const descriptor: MediaArtifactDescriptor = {
        artifactId: randomBytes(16).toString("hex"),
        mimeType,
        byteLength: data.length,
        sha256: createHash("sha256").update(data).digest("hex"),
        expiresAt: Date.now() + 300_000,
      };
      artifactIndex.set(descriptor.artifactId, { sessionId, mimeType, data, descriptor });
      return descriptor;
    },
    get openGate() {
      return state.openGate;
    },
    set openGate(v: Promise<void> | null) {
      state.openGate = v;
    },
    get closeGate() {
      return state.closeGate;
    },
    set closeGate(v: Promise<void> | null) {
      state.closeGate = v;
    },
    get failNavigateCode() {
      return state.failNavigateCode;
    },
    set failNavigateCode(v: string | null) {
      state.failNavigateCode = v;
    },
    get failReloadCode() {
      return state.failReloadCode;
    },
    set failReloadCode(v: string | null) {
      state.failReloadCode = v;
    },
    get reloadAnswer() {
      return state.reloadAnswer;
    },
    set reloadAnswer(v: Record<string, unknown> | null) {
      state.reloadAnswer = v;
    },
    get failSnapshotCode() {
      return state.failSnapshotCode;
    },
    set failSnapshotCode(v: string | null) {
      state.failSnapshotCode = v;
    },
    get failActCode() {
      return state.failActCode;
    },
    set failActCode(v: string | null) {
      state.failActCode = v;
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
    get screenshotArtifactAnswer() {
      return state.screenshotArtifactAnswer;
    },
    set screenshotArtifactAnswer(v: Record<string, unknown> | null) {
      state.screenshotArtifactAnswer = v;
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
    set actResult(v: Record<string, unknown> | null) {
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
    get artifactStatusOverride() {
      return state.artifactStatusOverride;
    },
    set artifactStatusOverride(v: number | null) {
      state.artifactStatusOverride = v;
    },
    get artifactStall() {
      return state.artifactStall;
    },
    set artifactStall(v: boolean) {
      state.artifactStall = v;
    },
    get artifactStreamCancelled() {
      return state.artifactStreamCancelled;
    },
    stop: async () => {
      await server.stop(true);
    },
  };
}
