import { errorJson } from "../../core/http/response";

const PAIRING_PATH = /^\/auth\/connect\/([^/]+)$/;

/** Escape a path for an HTML attribute (only `&`, `"`, `<`, `>` matter here). */
function escapeAttribute(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll('"', "&quot;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

/**
 * Fallback for requests that do not look like a top-level navigation. The
 * code stays unspent until the link is followed: unfurls never click.
 */
function previewPage(path: string): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Muzzle pairing link</title>
<meta name="viewport" content="width=device-width,initial-scale=1"></head>
<body style="font-family:system-ui;background:#08090b;color:#e6e6e6;padding:2rem">
<p>This is a Muzzle pairing link.</p>
<p><a href="${escapeAttribute(path)}?confirm=1" style="color:#b6f24a">Sign in to Muzzle</a>
— messaging apps and link previews do not redeem it.</p>
</body></html>`;
}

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
 * `Sec-Fetch-Mode: navigate`) gets a page with an explicit link instead, and
 * the code stays unspent: messaging apps unfurl links, and an unfurl must not
 * burn the login. Following that link (`?confirm=1`) always redeems, because a
 * browser that strips `Sec-Fetch-*` must still be able to sign in.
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
  const confirmed = url.searchParams.get("confirm") === "1";

  if (wantsHtml && !isNavigation && !confirmed) {
    return new Response(previewPage(url.pathname), {
      headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" },
    });
  }

  let code: string;
  try {
    code = decodeURIComponent(match[1] ?? "");
  } catch {
    return redirect("/login?pairing=invalid");
  }

  const token = code ? await deps.redeem(code) : undefined;
  if (!token) return redirect("/login?pairing=expired");

  return redirect("/clients", deps.cookie(req, token));
}

function redirect(path: string, cookie?: string): Response {
  const headers = new Headers({ location: path });
  if (cookie) headers.append("set-cookie", cookie);
  return new Response(null, { status: 302, headers });
}
