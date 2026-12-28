/**
 * Test-only local HTTPS login target used to validate the browser
 * egress path (browser e2e suite).
 *
 * HTTPS ONLY (plain-HTTP and echo servers are deliberately not provided —
 * the suite proves the HTTPS/443 path). The site has:
 *  - GET  /          login form (autocomplete attributes let the navigator
 *                    fill it generically) plus subresources on another host
 *                    (no host allowlist exists; those CONNECTs are attempted
 *                    and fail at the exclave dialer's DNS check)
 *  - POST /login     form login; sets an HttpOnly session cookie on success
 *  - GET  /private   protected page, requires the session cookie
 *  - GET  /redirect  302 to another host (proves redirects are followed and
 *                    fail at the exclave dialer, not at an allowlist)
 *  - GET  /echo-peer plain-text peer address (proves which IP the target sees)
 *  - GET  /editable  page with non-empty contenteditable content (proves the
 *                    navigator captures it with the editable regions emptied
 *                    and restored — the text never appears in the snapshot)
 *  - GET  /frame-loading
 *                    page shaped like the Cloudflare Turnstile interstitial
 *                    (ticket bafyreiftxtlm7en3psbbpumibienw2qmerytrhcya4izaid7pm4s3pid64):
 *                    a main-frame editable secret, a main-frame password
 *                    input, a loaded child iframe carrying its own editable
 *                    secret and password input, and a LOADING iframe
 *                    (added after the load event, pointing at /hang) that
 *                    never commits a document — the snapshot must succeed
 *                    without leaking any editable text, and the screenshot
 *                    must succeed despite the wedged frame (ticket
 *                    bafyreia45kletk72gpwbyjxoycalfkh5p7tcdjq47rntjkta5otf3cfxkm)
 *  - GET  /frame-child
 *                    child frame page for /frame-loading (static marker, an
 *                    editable secret, an interactive checkbox whose
 *                    frame-qualified fNeN ref proves the browser_act click
 *                    path inside iframes, and a password input with a
 *                    Show-password toggle proving the screenshot disclosure
 *                    protection still covers capturable child frames)
 *  - GET  /hang     accepts the request and never responds (keeps an iframe
 *                    navigation pending forever)
 *  - GET  /coords    coordinate-click target shaped like a challenge widget
 *                    that is ABSENT from the aria snapshot: the button lives
 *                    in a closed shadow root at a fixed absolute position
 *                    (center = viewport point 350,175 on the default
 *                    1280x720 viewport), and a light-DOM state line flips to
 *                    "shadow-widget-clicked" when the widget is clicked —
 *                    proves browser_act click_at end-to-end (ticket
 *                    bafyreihrlhmorda3xygnzgdpsgmtzyuv2xewobvrp62z6mhjoheqfjkt74)
 *  - GET  /inline    JS-driven login form: submit shows an inline error
 *                    WITHOUT navigation (failed login stays diagnosable), plus
 *                    a "Show password" toggle that flips the input to
 *                    type="text" (proves the screenshot disclosure protection:
 *                    browser_screenshot is blocked while the password is
 *                    revealed, and succeeds once it is hidden again)
 *  - GET  /mirror    round-3 E38 fixture: a password input whose value page
 *                    JS copies into a visible <span> on every input event.
 *                    After browser_fill_secret the filled password is mirrored
 *                    into RENDERED TEXT, so browser_snapshot must be refused
 *                    with snapshot_blocked_sensitive (and never contain the
 *                    password) exactly like browser_screenshot is blocked with
 *                    screenshot_blocked_sensitive; navigating away clears the
 *                    protection and the snapshot succeeds again
 *  - POST /api/login JSON login endpoint for the /inline page (401 on bad
 *                    credentials, 200 + session cookie on success)
 *  - GET  /download  attachment response (Content-Disposition: attachment,
 *                    deterministic DOWNLOAD_PAYLOAD bytes) — the file
 *                    download fixture: navigating to it must answer a
 *                    successful navigation carrying a download descriptor
 *  - GET  /missing-download
 *                    404 attachment response (Content-Disposition:
 *                    attachment, EMPTY body) - the 0.9.6 regression
 *                    fixture (ticket
 *                    bafyreidoxynl4k3yriyi35bm7e5uomkiky3x27tewjeicd3uume2hr64gu):
 *                    Firefox rejects page.goto with NS_BINDING_ABORTED and
 *                    no download event fires, so the navigation must answer
 *                    a SUCCESSFUL result carrying httpStatus 404 and NO
 *                    download descriptor - not the generic navigator_error,
 *                    and nothing ingested into the ring buffer
 *  - GET  /download-page  page with a download link to /download for the
 *                    click-triggered (browser_act) download path
 *  - GET  /async-download  page whose button starts the /download navigation
 *                    1.5 s AFTER the click (setTimeout) — the async download
 *                    case: the act result cannot carry the descriptor, the
 *                    session ring buffer / browser.downloads must
 *  - GET  /drag-slider  0.9.19 drag fixture: a custom div-based slider at a
 *                    deterministic absolute position (track left:100px
 *                    top:200px 400x24, 24px thumb, MAX marker at
 *                    left:520px top:200px 60x24). Plain mouse-event
 *                    handlers (mousedown/mousemove/mouseup) move the thumb
 *                    and recompute the value, so BOTH ref-based and
 *                    coordinate-based browser.act drags work; the thumb
 *                    (role=slider) and the MAX marker (role=button) carry
 *                    aria refs, and the light-DOM state line shows
 *                    "slider-value: N"
 *  - GET  /drag-drop    0.9.19 drag fixture: a draggable chip and a drop
 *                    zone driven by MOUSE events, not HTML5 dnd (raw
 *                    CDP/Playwright mouse events — what the navigator's
 *                    drag action uses — do not synthesize a native HTML5
 *                    drag session in Firefox, so draggable=true /
 *                    dragstart / drop would never fire; custom
 *                    mouse-event widgets are also what real-world sliders
 *                    and kanban boards use). Dropping the chip inside the
 *                    zone flips the light-DOM #drop-state line to
 *                    "drop-state: dropped"
 *  - GET  /drag-shadow  0.9.19 coordinate-drag fixture shaped like /coords:
 *                    the draggable knob and its drop pad live in a CLOSED
 *                    shadow root (absent from the aria snapshot by design)
 *                    at a deterministic position (host left:200px top:300px
 *                    300x60; knob center (230,330), pad center (470,330));
 *                    a light-DOM state line flips to
 *                    "shadow-widget-dragged" when the knob is dragged onto
 *                    the pad
 *  - GET  /frame-drag   0.9.19 iframe-drag fixture: parent page with a
 *                    light-DOM state line and a same-origin child iframe
 *                    (/frame-drag-child) carrying a draggable element and
 *                    a drop target (frame-qualified fNeN refs); a drop
 *                    inside the child updates the PARENT state line
 *                    directly to "frame-drag-dropped"
 *  - GET  /reload-counter
 *                    0.9.19 reload fixture: a counter incremented per
 *                    request, rendered into the page ("reload-count: N"),
 *                    plus a persistent marker cookie set on the first
 *                    visit; the page renders whether the REQUEST carried
 *                    the cookie ("reload-cookie: present|absent") — proves
 *                    browser.reload re-requests the document while
 *                    cookies survive
 *  - GET  /reload-404   0.9.19 reload fixture: serves 200 with a visit
 *                    marker on ODD visits and 404 on EVEN visits
 *                    (counter-based) so a reload test can assert the
 *                    post-reload result reflects the new status
 *  - GET  /profile-probe
 *                    0.9.22 persistent-profile storage probe: the page READS
 *                    localStorage ("muzzle_ls_probe") and an IndexedDB record
 *                    BEFORE writing them, and the server sets a persistent
 *                    probe cookie, rendering whether the REQUEST carried it.
 *                    The first visit therefore renders every store as
 *                    "absent" (and performs the writes); a visit after a
 *                    profile save/restore renders "present". "probe-writes:
 *                    done" is rendered only once the IndexedDB transaction
 *                    has committed, giving the driver a deterministic signal
 *                    that all three writes have landed before it issues a
 *                    zero-wait browser.close (the 0.9.21 localStorage
 *                    regression shape).
 *
 * Every request is logged to stdout as one JSON line
 * {ts, server:"https", method, url, peer} — the e2e suite greps these lines
 * to prove the target observes the exclave agent's source IP (the egress data
 * path exits from the exclave host), never the navigator's.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import type http from "node:http";
import https from "node:https";
import type net from "node:net";

export const TEST_USER = "alice";
export const DEFAULT_TARGET_PASSWORD = "s3cret]poc[pass";
export const UNRESOLVABLE_HOST = "disallowed.example";
/** Deterministic payload served by the /download fixture route. */
export const DOWNLOAD_PAYLOAD = Buffer.from(
  "muzzle-e2e-download-payload: navigator file download support\n",
  "utf8",
);

/**
 * Deterministic geometry of the 0.9.19 drag fixtures (default 1280x720
 * viewport, body margin 0, CSS pixels). The e2e tests assert against these
 * constants so a fixture layout change fails loudly instead of silently
 * dragging at the wrong point.
 */
/** /drag-slider: thumb center at value 0 (left end of the track). */
export const DRAG_SLIDER_THUMB_START = { x: 112, y: 212 } as const;
/** /drag-slider: MAX marker center (the ref-drag destination). */
export const DRAG_SLIDER_MAX_MARKER = { x: 550, y: 212 } as const;
/** /drag-drop: chip center (ref-drag source). */
export const DRAG_DROP_CHIP = { x: 160, y: 420 } as const;
/** /drag-drop: drop-zone center (coordinate-drag destination). */
export const DRAG_DROP_ZONE = { x: 500, y: 460 } as const;
/** /drag-shadow: closed-shadow knob center (coordinate-drag source). */
export const DRAG_SHADOW_KNOB = { x: 230, y: 330 } as const;
/** /drag-shadow: closed-shadow drop-pad center (coordinate-drag destination). */
export const DRAG_SHADOW_PAD = { x: 470, y: 330 } as const;

export interface TargetOptions {
  host?: string; // bind address (default 0.0.0.0)
  httpsPort?: number; // default 443
  password?: string; // default DEFAULT_TARGET_PASSWORD
  tlsKeyPath: string; // PEM file paths (mounted from the state dir)
  tlsCertPath: string;
  log?: (m: string) => void;
}

export interface TargetHandle {
  httpsPort: number;
  stop: () => Promise<void>;
}

export async function startTarget(opts: TargetOptions): Promise<TargetHandle> {
  const host = opts.host ?? "0.0.0.0";
  const password = opts.password ?? DEFAULT_TARGET_PASSWORD;
  const log = opts.log ?? ((m: string) => console.log(m));

  // Sockets held open by /hang — destroyed on stop() so teardown cannot
  // hang on a never-answered request.
  const hangingSockets = new Set<net.Socket>();

  // 0.9.19 reload fixtures: per-server-start visit counters (the target
  // container is fresh per suite run, so the first hit of a run is visit 1).
  let reloadCounter = 0;
  let reload404Counter = 0;

  // One JSON line per request — greppable proof of the observed peer address.
  const record = (req: http.IncomingMessage) => {
    const line = {
      ts: new Date().toISOString(),
      server: "https",
      method: req.method ?? "",
      url: req.url ?? "",
      peer: `${req.socket.remoteAddress ?? "?"}:${req.socket.remotePort ?? "?"}`,
    };
    console.log(JSON.stringify(line));
  };

  const loginPage = `<!doctype html><html><body>
<h1>POC login</h1>
<form method="POST" action="/login">
<input id="user" name="user" autocomplete="username" />
<input id="pass" name="pass" type="password" autocomplete="current-password" />
<button id="submit" type="submit">Log in</button>
</form>
<img src="https://${UNRESOLVABLE_HOST}/pixel.png" />
<script src="https://${UNRESOLVABLE_HOST}/x.js"></script>
</body></html>`;

  // JS-driven login page: submit stays on the SAME document (no navigation)
  // and shows an inline error on failure — a failed login must remain
  // diagnosable via screenshot. The "Show password" toggle flips the input
  // to type="text", revealing the filled password in plain text.
  const inlinePage = `<!doctype html><html><body>
<h1>Inline login</h1>
<form id="login-form">
<input id="user" name="user" autocomplete="username" />
<input id="pass" name="pass" type="password" autocomplete="current-password" />
<button id="toggle-show" type="button">Show password</button>
<button id="submit" type="submit">Log in</button>
</form>
<div id="error" style="display:none;color:red"></div>
<div id="result"></div>
<script>
document.getElementById("toggle-show").addEventListener("click", function () {
  var pass = document.getElementById("pass");
  var showing = pass.type === "text";
  pass.type = showing ? "password" : "text";
  document.getElementById("toggle-show").textContent = showing ? "Show password" : "Hide password";
});
document.getElementById("login-form").addEventListener("submit", function (e) {
  e.preventDefault();
  var user = document.getElementById("user").value;
  var pass = document.getElementById("pass").value;
  fetch("/api/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ user: user, pass: pass })
  }).then(function (resp) {
    var errDiv = document.getElementById("error");
    var resultDiv = document.getElementById("result");
    if (resp.ok) {
      errDiv.style.display = "none";
      resultDiv.textContent = "Logged in as " + user;
    } else {
      errDiv.textContent = "Invalid username or password";
      errDiv.style.display = "block";
      resultDiv.textContent = "";
    }
  });
});
</script>
</body></html>`;

  const httpsServer = https.createServer(
    {
      key: fs.readFileSync(opts.tlsKeyPath),
      cert: fs.readFileSync(opts.tlsCertPath),
    },
    (req, res) => {
      record(req);
      if (req.method === "GET" && req.url === "/") {
        res.setHeader("content-type", "text/html");
        res.end(loginPage);
      } else if (req.method === "POST" && req.url === "/login") {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          const params = new URLSearchParams(body);
          if (params.get("user") === TEST_USER && params.get("pass") === password) {
            const cookie = `session=${crypto.randomBytes(16).toString("hex")}`;
            // Max-Age makes this a PERSISTENT cookie: a session cookie (no
            // Max-Age/Expires) is discarded by Firefox on a clean
            // launchPersistentContext close, so the Phase 1 profile test
            // could never restore auth from a saved profile. Ephemeral
            // sessions discard their whole profile dir on close, so existing
            // tests are unaffected.
            res.setHeader("set-cookie", `${cookie}; HttpOnly; Path=/; Max-Age=3600`);
            res.writeHead(302, { location: "/private" });
            res.end();
          } else {
            res.writeHead(401);
            res.end("bad credentials");
          }
        });
      } else if (req.method === "GET" && req.url === "/private") {
        const cookie = req.headers.cookie ?? "";
        if (!cookie.includes("session=")) {
          res.writeHead(401);
          res.end("authentication required");
          return;
        }
        res.setHeader("content-type", "text/html");
        res.end(
          `<html><body><h1>Private</h1><p>Logged in as ${TEST_USER}</p>` +
            "<p>cookie-present: true</p></body></html>",
        );
      } else if (req.method === "GET" && req.url === "/redirect") {
        res.writeHead(302, { location: `https://${UNRESOLVABLE_HOST}/` });
        res.end();
      } else if (req.method === "GET" && req.url === "/echo-peer") {
        res.setHeader("content-type", "text/plain");
        res.end(`${req.socket.remoteAddress ?? "?"}:${req.socket.remotePort ?? "?"}\n`);
      } else if (req.method === "GET" && req.url === "/editable") {
        // A page with non-empty contenteditable content. The aria
        // snapshot renders it byte-identically to static text, so the
        // navigator clears the region around the capture and restores it
        // afterwards — the e2e asserts the snapshot succeeds WITHOUT the
        // editable text in it.
        res.setHeader("content-type", "text/html");
        res.end(
          `<html><body><h1>Editable</h1>` +
            `<div contenteditable="true">EDITABLE-SECRET-TEXT</div>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/hang") {
        // Never respond: the requesting iframe navigation stays pending
        // forever (the frame never commits a document). The socket is
        // tracked so stop() can destroy it.
        hangingSockets.add(req.socket);
        req.socket.on("close", () => hangingSockets.delete(req.socket));
      } else if (req.method === "GET" && req.url === "/frame-child") {
        // Child frame page for /frame-loading: a static marker (proves the
        // frame was captured, not skipped), an editable secret (proves the
        // in-frame clear ran — a skipped capturable frame would leak it),
        // an interactive checkbox (proves interactive controls inside
        // iframes get frame-qualified fNeN refs — the browser_act click
        // path for challenge widgets like the Turnstile checkbox), and a
        // password input with a Show-password toggle (proves the screenshot
        // disclosure mask + reveal scan still cover capturable child frames
        // on the challenge-shaped page).
        res.setHeader("content-type", "text/html");
        res.end(
          `<html><body><p>child static marker</p>` +
            `<div contenteditable="true">CHILD-EDITABLE-SECRET-TEXT</div>` +
            `<label><input type="checkbox" /> Verify you are human</label>` +
            `<input id="child-pass" type="password" aria-label="Child password" autocomplete="new-password" />` +
            `<button id="child-toggle" type="button">Show child password</button>` +
            `<script>` +
            `document.getElementById("child-toggle").addEventListener("click", function () {` +
            `  var p = document.getElementById("child-pass");` +
            `  var showing = p.type === "text";` +
            `  p.type = showing ? "password" : "text";` +
            `  this.textContent = showing ? "Show child password" : "Hide child password";` +
            `});` +
            `</script>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/frame-loading") {
        // Turnstile-interstitial shape: the loading iframe is added AFTER
        // the load event (like the Cloudflare challenge script adds the
        // widget iframe), so navigation's load wait is not blocked while
        // the frame still never commits a document. The main frame carries
        // its own password input (a screenshot mask target in the main
        // frame) next to the loaded child iframe.
        res.setHeader("content-type", "text/html");
        res.end(
          `<html><body><h1>Frame loading</h1>` +
            `<div contenteditable="true">MAIN-EDITABLE-SECRET-TEXT</div>` +
            `<input id="main-pass" type="password" aria-label="Main password" autocomplete="current-password" />` +
            `<iframe src="/frame-child"></iframe>` +
            `<script>` +
            `window.addEventListener("load", function () {` +
            `  var f = document.createElement("iframe");` +
            `  f.src = "/hang";` +
            `  document.body.appendChild(f);` +
            `});` +
            `</script>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/coords") {
        // Coordinate-click target shaped like the real Cloudflare Turnstile
        // case: the clickable widget lives in a CLOSED shadow root, which the
        // aria snapshot does NOT pierce — so browser_snapshot exposes no ref
        // for it and browser_act has nothing to click by ref. The fallback is
        // click_at at viewport pixel coordinates. The host is absolutely
        // positioned at a fixed spot (body margin 0), so on the default
        // 1280x720 viewport the button's center is the deterministic point
        // (350, 175). The light-DOM state line proves the click landed.
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><head><style>body{margin:0}</style></head><body>` +
            `<h1>Coordinate click</h1>` +
            `<div id="widget-host" style="position:absolute;left:200px;top:150px;width:300px;height:50px"></div>` +
            `<div id="coord-state">not-clicked</div>` +
            `<script>` +
            `var host = document.getElementById("widget-host");` +
            `var root = host.attachShadow({ mode: "closed" });` +
            `var btn = document.createElement("button");` +
            `btn.id = "shadow-btn";` +
            `btn.textContent = "Verify you are human";` +
            `btn.style.cssText = "width:300px;height:50px";` +
            `btn.addEventListener("click", function () {` +
            `  document.getElementById("coord-state").textContent = "shadow-widget-clicked";` +
            `});` +
            `root.appendChild(btn);` +
            `</script>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/inline") {
        // JS-driven login page for the screenshot disclosure protection
        // e2e: inline error without navigation, Show-password toggle.
        res.setHeader("content-type", "text/html");
        res.end(inlinePage);
      } else if (req.method === "GET" && req.url === "/mirror") {
        // Round-3 E38 fixture: the page copies the filled password into a
        // visible <span> on every input event. Playwright's fill dispatches
        // an input event, so after browser_fill_secret the password is
        // mirrored into RENDERED TEXT — the snapshot reveal scan must refuse
        // the snapshot closed (snapshot_blocked_sensitive) instead of
        // returning the plaintext, exactly like the screenshot channel.
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><body>` +
            `<h1>Mirror login</h1>` +
            `<input id="pass" type="password" autocomplete="current-password" aria-label="Password" />` +
            `<span id="mirror"></span>` +
            `<script>` +
            `document.getElementById("pass").addEventListener("input", function () {` +
            `  document.getElementById("mirror").textContent = this.value;` +
            `});` +
            `</script>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/download") {
        // File-download fixture (navigator file download support e2e): an
        // attachment response with a deterministic payload. Navigating to it
        // rejects page.goto with "Download is starting" (treated as a
        // successful navigation carrying the download descriptor); clicking
        // the /download-page link triggers the act-path download.
        res.writeHead(200, {
          "content-type": "application/octet-stream",
          "content-disposition": 'attachment; filename="e2e-download.bin"',
        });
        res.end(DOWNLOAD_PAYLOAD);
      } else if (req.method === "GET" && req.url === "/missing-download") {
        // 0.9.6 regression fixture (ticket
        // bafyreidoxynl4k3yriyi35bm7e5uomkiky3x27tewjeicd3uume2hr64gu): a
        // 404 attachment response with an EMPTY body. Firefox rejects
        // page.goto with NS_BINDING_ABORTED and NO download event fires
        // (the browser never starts a download for an error attachment) -
        // the navigation must answer a SUCCESSFUL result carrying
        // httpStatus 404 and NO download descriptor, not the generic
        // navigator_error, and nothing may be ingested.
        res.writeHead(404, {
          "content-type": "application/octet-stream",
          "content-disposition": 'attachment; filename="missing.bin"',
          "content-length": "0",
        });
        res.end();
      } else if (req.method === "GET" && req.url === "/download-page") {
        // Page carrying a download link for the click-triggered download
        // path (browser_act click -> download descriptor in the act result).
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><body>` +
            `<h1>Download page</h1>` +
            `<a id="dl" href="/download" download>Get the file</a>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/async-download") {
        // Page whose button triggers the download ASYNCHRONOUSLY (1.5 s
        // after the click, via setTimeout + location change): the act result
        // cannot carry the descriptor — the session ring buffer records it
        // and browser.downloads lists it (the async download contract).
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><body>` +
            `<h1>Async download</h1>` +
            `<button id="go">Start delayed download</button>` +
            `<script>` +
            `document.getElementById("go").addEventListener("click", function () {` +
            `  setTimeout(function () { window.location.href = "/download"; }, 1500);` +
            `});` +
            `</script>` +
            `</body></html>`,
        );
      } else if (req.method === "POST" && req.url === "/api/login") {
        // JSON login endpoint for the /inline page. 401 on bad credentials
        // (the page shows an inline error WITHOUT navigating), 200 + session
        // cookie on success.
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          let parsed: { user?: string; pass?: string } = {};
          try {
            parsed = JSON.parse(body) as { user?: string; pass?: string };
          } catch {
            // Malformed JSON — treated as bad credentials below.
          }
          if (parsed.user === TEST_USER && parsed.pass === password) {
            const cookie = `session=${crypto.randomBytes(16).toString("hex")}`;
            // Persistent cookie (Max-Age) — see the /login note above.
            res.setHeader("set-cookie", `${cookie}; HttpOnly; Path=/; Max-Age=3600`);
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ ok: true }));
          } else {
            res.writeHead(401, { "content-type": "application/json" });
            res.end(JSON.stringify({ ok: false }));
          }
        });
      } else if (req.method === "GET" && req.url === "/drag-slider") {
        // 0.9.19 drag fixture: a custom div-based slider at a deterministic
        // absolute position (body margin 0, default 1280x720 viewport).
        // Plain mouse-event handlers move the thumb and recompute the
        // value, so BOTH ref-based and coordinate-based browser.act drags
        // work; the thumb (role=slider) and the MAX marker (role=button)
        // carry aria refs. Geometry: track left:100 top:200 400x24; thumb
        // 24x24 with center (112,212) at value 0; MAX marker 60x24 at
        // left:520 top:200 with center (550,212). The thumb clamps at the
        // track ends, so a drag past the MAX marker still lands on 100.
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><head><style>body{margin:0}</style></head><body>` +
            `<h1>Drag slider</h1>` +
            `<div id="slider-track" style="position:absolute;left:100px;top:200px;width:400px;height:24px;background:#ddd">` +
            `<div id="slider-thumb" role="slider" aria-label="Slider thumb" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0" tabindex="0" style="position:absolute;left:0;top:0;width:24px;height:24px;background:#36c"></div>` +
            `</div>` +
            `<div id="slider-max" role="button" aria-label="Slider maximum" style="position:absolute;left:520px;top:200px;width:60px;height:24px;background:#ccc;text-align:center">MAX</div>` +
            `<div id="slider-state">slider-value: 0</div>` +
            `<script>` +
            `var thumb = document.getElementById("slider-thumb");` +
            `var state = document.getElementById("slider-state");` +
            `var TRACK_LEFT = 100, TRACK_WIDTH = 400, THUMB = 24;` +
            `var dragging = false;` +
            `function setFromCursor(cx) {` +
            `  var left = Math.max(0, Math.min(TRACK_WIDTH - THUMB, cx - TRACK_LEFT - THUMB / 2));` +
            `  thumb.style.left = left + "px";` +
            `  var v = Math.round((left / (TRACK_WIDTH - THUMB)) * 100);` +
            `  thumb.setAttribute("aria-valuenow", String(v));` +
            `  state.textContent = "slider-value: " + v;` +
            `}` +
            `thumb.addEventListener("mousedown", function (e) { dragging = true; e.preventDefault(); });` +
            `document.addEventListener("mousemove", function (e) { if (dragging) setFromCursor(e.clientX); });` +
            `document.addEventListener("mouseup", function () { dragging = false; });` +
            `</script>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/drag-drop") {
        // 0.9.19 drag fixture: a draggable chip + drop zone driven by plain
        // MOUSE events, NOT HTML5 drag-and-drop. Raw CDP/Playwright mouse
        // events (what the navigator's drag action uses) do not synthesize
        // a native HTML5 drag session in Firefox — draggable=true /
        // dragstart / dragover / drop would never fire — so the fixture
        // uses mousedown/mousemove/mouseup like real-world custom widgets
        // (sliders, kanban chips). Chip 120x40 at left:100 top:400, center
        // (160,420); zone 200x120 at left:400 top:400, center (500,460).
        // Dropping the chip inside the zone flips the light-DOM state line
        // to "drop-state: dropped".
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><head><style>body{margin:0}</style></head><body>` +
            `<h1>Drag drop</h1>` +
            `<div id="drag-chip" role="button" aria-label="Draggable chip" style="position:absolute;left:100px;top:400px;width:120px;height:40px;background:#fc6">Drag me</div>` +
            `<div id="drop-zone" role="button" aria-label="Drop zone" style="position:absolute;left:400px;top:400px;width:200px;height:120px;border:2px dashed #666">Drop here</div>` +
            `<div id="drop-state">drop-state: idle</div>` +
            `<script>` +
            `var chip = document.getElementById("drag-chip");` +
            `var zone = document.getElementById("drop-zone");` +
            `var state = document.getElementById("drop-state");` +
            `var dragging = false;` +
            `chip.addEventListener("mousedown", function (e) { dragging = true; e.preventDefault(); });` +
            `document.addEventListener("mousemove", function (e) {` +
            `  if (!dragging) return;` +
            `  chip.style.left = (e.clientX - 60) + "px";` +
            `  chip.style.top = (e.clientY - 20) + "px";` +
            `});` +
            `document.addEventListener("mouseup", function (e) {` +
            `  if (!dragging) return;` +
            `  dragging = false;` +
            `  var inside = e.clientX >= 400 && e.clientX <= 600 && e.clientY >= 400 && e.clientY <= 520;` +
            `  if (inside) {` +
            `    state.textContent = "drop-state: dropped";` +
            `    zone.textContent = "Dropped!";` +
            `  }` +
            `  chip.style.left = "100px";` +
            `  chip.style.top = "400px";` +
            `});` +
            `</script>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/drag-shadow") {
        // 0.9.19 coordinate-drag fixture shaped like /coords: the draggable
        // knob and its drop pad live in a CLOSED shadow root, which the aria
        // snapshot does NOT pierce — so no ref exists for them and only a
        // coordinate-mode drag can reach them. Deterministic geometry (body
        // margin 0): host left:200 top:300 300x60; knob 60x60 at the left
        // end, center (230,330); pad 60x60 at the right end, center
        // (470,330). Mouse-event based; dragging the knob onto the pad
        // flips the light-DOM state line to "shadow-widget-dragged".
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><head><style>body{margin:0}</style></head><body>` +
            `<h1>Shadow drag</h1>` +
            `<div id="drag-shadow-host" style="position:absolute;left:200px;top:300px;width:300px;height:60px"></div>` +
            `<div id="drag-shadow-state">shadow-drag-pending</div>` +
            `<script>` +
            `var host = document.getElementById("drag-shadow-host");` +
            `var root = host.attachShadow({ mode: "closed" });` +
            `var knob = document.createElement("div");` +
            `knob.style.cssText = "position:absolute;left:0;top:0;width:60px;height:60px;background:#36c";` +
            `var pad = document.createElement("div");` +
            `pad.style.cssText = "position:absolute;left:240px;top:0;width:60px;height:60px;background:#ccc";` +
            `root.appendChild(knob);` +
            `root.appendChild(pad);` +
            `var dragging = false;` +
            `knob.addEventListener("mousedown", function (e) { dragging = true; e.preventDefault(); });` +
            `document.addEventListener("mousemove", function (e) {` +
            `  if (!dragging) return;` +
            `  var rect = host.getBoundingClientRect();` +
            `  knob.style.left = Math.max(0, Math.min(240, e.clientX - rect.left - 30)) + "px";` +
            `});` +
            `document.addEventListener("mouseup", function (e) {` +
            `  if (!dragging) return;` +
            `  dragging = false;` +
            `  var rect = host.getBoundingClientRect();` +
            `  var kx = e.clientX - rect.left, ky = e.clientY - rect.top;` +
            `  if (kx >= 240 && kx <= 300 && ky >= 0 && ky <= 60) {` +
            `    document.getElementById("drag-shadow-state").textContent = "shadow-widget-dragged";` +
            `  }` +
            `});` +
            `</script>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/frame-drag") {
        // 0.9.19 iframe-drag fixture: parent page with a light-DOM state
        // line and a same-origin child iframe (/frame-drag-child) carrying
        // a draggable element and a drop target (frame-qualified fNeN
        // refs). A drop inside the child updates the PARENT state line
        // directly (same-origin) to "frame-drag-dropped".
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><body>` +
            `<h1>Frame drag</h1>` +
            `<div id="frame-drag-state">frame-drag-pending</div>` +
            `<iframe src="/frame-drag-child" style="border:0;width:400px;height:200px"></iframe>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/frame-drag-child") {
        // Child page for /frame-drag: mouse-event based drag (same reason
        // as /drag-drop — no HTML5 dnd under raw CDP mouse events). The
        // source and target sit fully inside the 400x200 iframe so the
        // whole drag stays within the child document. Dropping the source
        // on the target updates the parent page's state line.
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><head><style>body{margin:0}</style></head><body>` +
            `<p>frame drag child</p>` +
            `<div id="child-drag-source" role="button" aria-label="Child drag source" style="position:absolute;left:20px;top:60px;width:100px;height:40px;background:#fc6">Drag me</div>` +
            `<div id="child-drop-target" role="button" aria-label="Child drop target" style="position:absolute;left:220px;top:60px;width:120px;height:80px;border:2px dashed #666">Drop here</div>` +
            `<script>` +
            `var src = document.getElementById("child-drag-source");` +
            `var dragging = false;` +
            `src.addEventListener("mousedown", function (e) { dragging = true; e.preventDefault(); });` +
            `document.addEventListener("mousemove", function (e) {` +
            `  if (!dragging) return;` +
            `  src.style.left = (e.clientX - 50) + "px";` +
            `  src.style.top = (e.clientY - 20) + "px";` +
            `});` +
            `document.addEventListener("mouseup", function (e) {` +
            `  if (!dragging) return;` +
            `  dragging = false;` +
            `  var inside = e.clientX >= 220 && e.clientX <= 340 && e.clientY >= 60 && e.clientY <= 140;` +
            `  if (inside) {` +
            `    window.parent.document.getElementById("frame-drag-state").textContent = "frame-drag-dropped";` +
            `  }` +
            `  src.style.left = "20px";` +
            `  src.style.top = "60px";` +
            `});` +
            `</script>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/reload-counter") {
        // 0.9.19 reload fixture: a counter incremented per request and
        // rendered into the page, plus a persistent marker cookie set on
        // the first visit. The page renders whether the REQUEST carried
        // the cookie, so a test can prove browser.reload re-requested the
        // document (count incremented) while cookies survived (present).
        reloadCounter += 1;
        const cookie = req.headers.cookie ?? "";
        const hasMarker = cookie.includes("reload_marker=");
        if (!hasMarker) {
          // Persistent (Max-Age) marker cookie; the value is a fixed
          // non-secret token, never a session credential.
          res.setHeader("set-cookie", "reload_marker=v1; Path=/; Max-Age=3600");
        }
        res.setHeader("content-type", "text/html");
        res.end(
          `<html><body><h1>Reload counter</h1>` +
            `<p id="reload-count">reload-count: ${reloadCounter}</p>` +
            `<p id="reload-cookie">reload-cookie: ${hasMarker ? "present" : "absent"}</p>` +
            `</body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/reload-404") {
        // 0.9.19 reload fixture: 200 with a visit marker on ODD visits, 404
        // on EVEN visits (counter-based), so a reload test can assert the
        // post-reload result reflects the NEW status (NavigateResult
        // httpStatus) instead of the pre-reload one.
        reload404Counter += 1;
        const odd = reload404Counter % 2 === 1;
        res.writeHead(odd ? 200 : 404, { "content-type": "text/html" });
        res.end(
          `<html><body><p id="reload-404-marker">reload-404-visit: ${reload404Counter} status ${odd ? "ok" : "missing"}</p></body></html>`,
        );
      } else if (req.method === "GET" && req.url === "/profile-probe") {
        // 0.9.22 persistent-profile storage probe (see the header comment):
        // read-before-write for localStorage and IndexedDB, a server-set
        // persistent probe cookie rendered from the request headers, and a
        // "probe-writes: done" marker rendered only after the IndexedDB
        // transaction commits. The cookie value is a fixed non-secret token,
        // never a session credential.
        const cookie = req.headers.cookie ?? "";
        const hasProbeCookie = cookie.includes("probe_cookie=");
        res.setHeader("set-cookie", "probe_cookie=v1; Path=/; Max-Age=3600");
        res.setHeader("content-type", "text/html");
        res.end(
          `<!doctype html><html><body>` +
            `<h1>Profile probe</h1>` +
            `<p id="cookie-probe">cookie-probe: ${hasProbeCookie ? "present" : "absent"}</p>` +
            `<p id="ls-probe">ls-probe: pending</p>` +
            `<p id="idb-probe">idb-probe: pending</p>` +
            `<p id="probe-writes">probe-writes: pending</p>` +
            `<script>` +
            `var lsState = "absent";` +
            `try { if (localStorage.getItem("muzzle_ls_probe") === "v1") lsState = "present"; } catch (e) {}` +
            `document.getElementById("ls-probe").textContent = "ls-probe: " + lsState;` +
            `try { localStorage.setItem("muzzle_ls_probe", "v1"); } catch (e) {}` +
            `var idbState = "absent";` +
            `var openReq = indexedDB.open("muzzle_probe_db", 1);` +
            `openReq.onupgradeneeded = function () { openReq.result.createObjectStore("probe"); };` +
            `openReq.onsuccess = function () {` +
            `  var db = openReq.result;` +
            `  var tx = db.transaction("probe", "readwrite");` +
            `  var store = tx.objectStore("probe");` +
            `  var getReq = store.get("muzzle_idb_probe");` +
            `  getReq.onsuccess = function () {` +
            `    if (getReq.result === "v1") idbState = "present";` +
            `    document.getElementById("idb-probe").textContent = "idb-probe: " + idbState;` +
            `    store.put("v1", "muzzle_idb_probe");` +
            `  };` +
            `  tx.oncomplete = function () {` +
            `    document.getElementById("probe-writes").textContent = "probe-writes: done";` +
            `    db.close();` +
            `  };` +
            `};` +
            `openReq.onerror = function () {` +
            `  document.getElementById("idb-probe").textContent = "idb-probe: error";` +
            `  document.getElementById("probe-writes").textContent = "probe-writes: done";` +
            `};` +
            `</script>` +
            `</body></html>`,
        );
      } else {
        res.writeHead(404);
        res.end("nope");
      }
    },
  );
  await new Promise<void>((res) => httpsServer.listen(opts.httpsPort ?? 443, host, res));
  const httpsPort = (httpsServer.address() as net.AddressInfo).port;

  log(`target https up on ${host}:${httpsPort}`);
  return {
    httpsPort,
    stop: () =>
      new Promise<void>((res) => {
        for (const socket of hangingSockets) socket.destroy();
        httpsServer.close(() => res());
      }),
  };
}
