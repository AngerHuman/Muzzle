import type { IconName } from "../icons";

/**
 * The signed-in routes, in navigation order. One list feeds the router, the
 * sidebar and the page titles, so a nav item cannot point at a page that has
 * no title, and a title cannot exist without a page.
 */
export const SHELL_ROUTES = [
  { path: "/exclaves", title: "Exclaves", icon: "exclaves", hint: "Build & download agents" },
  { path: "/secrets", title: "Secrets", icon: "key", hint: "Access modes & scope" },
  { path: "/sources", title: "Sources", icon: "server", hint: "External secret stores" },
  { path: "/logs", title: "Logs", icon: "clock", hint: "Exclave ops activity" },
  {
    path: "/approvals",
    title: "Approvals",
    icon: "shield",
    hint: "Pending human decisions",
  },
  {
    path: "/browser",
    title: "Browser",
    icon: "globe",
    hint: "Live operator view",
  },
] as const satisfies readonly { path: string; title: string; icon: IconName; hint: string }[];

/** Every page the shell can render. */
export type ShellRoute = (typeof SHELL_ROUTES)[number]["path"];
/** Everything `window.location` can name, sign-in included. */
export type Route = ShellRoute | "/login";

/** Page title per route, derived — never a second list. */
export const ROUTE_TITLES = Object.fromEntries(
  SHELL_ROUTES.map((route) => [route.path, route.title]),
) as Record<ShellRoute, string>;

/** `/secrets/` and `/Secrets` both mean the secrets page. */
function normalize(pathname: string): string {
  return (pathname.replace(/\/+$/, "") || "/").toLowerCase();
}

export function isShellRoute(path: string): path is ShellRoute {
  return SHELL_ROUTES.some((route) => route.path === path);
}

/** The route the current URL names; anything unknown is the exclaves page. */
export function readRoute(): Route {
  const path = normalize(window.location.pathname);
  if (path === "/login") return "/login";
  return isShellRoute(path) ? path : "/exclaves";
}

/** Maps a navigation click onto a route the shell can actually render. */
export function toAppRoute(path: string): ShellRoute {
  return isShellRoute(path) ? path : "/exclaves";
}
