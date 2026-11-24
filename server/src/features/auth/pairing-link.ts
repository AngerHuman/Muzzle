import { errorJson } from "../../core/http/response";

const PAIRING_PATH = /^\/auth\/connect\/([^/]+)$/;

const LINK_PREVIEW_PAGE = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Muzzle pairing link</title>
<meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="font-family:system-ui;background:#08090b;color:#e6e6e6;padding:2rem">
<p>This is a Muzzle pairing link.</p>
<p>Open it in a browser to sign in. Messaging apps and link previews do not
redeem it.</p>
</body></html>`;

export interface PairingLinkDeps {
  /** Exchanges the one-time code for a session token; `undefined` if it is gone. */
  redeem(code: string): Promise<string | undefined>;
  /** `Set-Cookie` value carrying the session token. */
  cookie(req: Request, token: string): string;
}

/**
 * `GET /auth/connect/:code` — the browser's only way in. A real navigation
 * redeems the one-time code, sets the HttpOnly session cookie and redirects
 * to the console.
 *
 * A request that looks like a link preview (HTML `Accept` without
 * `Sec-Fetch-Mode: navigate`) gets a friendly page and does NOT spend the code:
 * messaging apps unfurl links, and an unfurl must not burn the login.
 */
export async function handlePairingLink(
  req: Request,
  url: URL,
  deps: PairingLinkDeps,
): Promise<Response | undefined> {
  const match = PAIRING_PATH.exec(url.pathname);
  if (!match) return undefined;

  if (req.method !== "GET") {
    return errorJson("Method not allowed.", 405, { allow: "GET" });
  }

  const wantsHtml = (req.headers.get("accept") ?? "").includes("text/html");
  const isNavigation = req.headers.get("sec-fetch-mode") === "navigate";

  if (wantsHtml && !isNavigation) {
    return new Response(LINK_PREVIEW_PAGE, {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
    });
  }

  let code: string;
  try {
    code = decodeURIComponent(match[1] ?? "");
  } catch {
    return redirect(req, "/login?pairing=invalid");
  }

  const token = code ? await deps.redeem(code) : undefined;
  if (!token) return redirect(req, "/login?pairing=expired");

  return redirect(req, "/clients", deps.cookie(req, token));
}

function redirect(req: Request, path: string, cookie?: string): Response {
  const headers = new Headers({ location: new URL(path, req.url).toString() });
  if (cookie) headers.append("set-cookie", cookie);
  return new Response(null, { status: 302, headers });
}
