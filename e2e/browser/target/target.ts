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
