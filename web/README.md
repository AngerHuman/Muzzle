# Muzzle Web Console

React 19 SPA for Muzzle: clients (enclaves), secrets, and the pairing-only
sign-in flow. It has no server of its own.

## How it runs

The SPA is built into `web/dist` and served by the main Muzzle process from
`MUZZLE_STATIC_DIR` (default: `web/dist`) with an SPA fallback, so `/clients`
and `/secrets` deep links work without extra routing.

```bash
# from the repository root
bun install
bun run build:web      # produces web/dist
bun run dev:server     # http://localhost:8081 — API + SPA
```

During development, run the Vite dev server (HMR) in a second terminal:

```bash
bun run dev:server     # the real Muzzle process on :8081
bun run dev:web        # Vite dev server on http://localhost:5173
```

Like opencode, the dev server does not proxy anything: the SPA talks to the
real server directly over CORS, and the dev origin must be allowlisted on the
server (`http://localhost:5173` already is, via the `MUZZLE_CORS_ORIGIN`
default; also the CSRF guard lets allowlisted origins post with a cookie). The
API origin is injected at dev time as `import.meta.env.VITE_API_BASE` from
`MUZZLE_URL` (default `http://localhost:8081`); production builds keep the
same-origin relative calls. There is still deliberately no proxy and no second
server process: the process that answers `/api` in dev is the real
production-like server.

The pairing link still points at the server origin (`MUZZLE_PUBLIC_URL`,
default `:8081`) — that is where the session cookie is set; the SameSite=Lax
cookie then travels with the SPA's cross-port fetches because ports do not
split a site. After redeeming a link, open `http://localhost:5173` in the
browser (the server-origin redirect only serves a UI if `web/dist` exists).

## Authentication

The browser cannot sign in with a password. The only entry point is a one-time
pairing link generated from the machine running Muzzle:

```bash
MUZZLE_PASSWORD=... bun run pair
# Open this link in a browser (valid 5 min, single use):
# http://127.0.0.1:8081/auth/connect/<code>
```

`bun run pair` talks to `POST /api/auth/pair` with HTTP Basic and prints the link
itself, so the URL never depends on the `Host` header the API saw. Useful
environment variables: `MUZZLE_URL` (API origin), `MUZZLE_PASSWORD`,
`MUZZLE_WEB_USERNAME`, `MUZZLE_PUBLIC_URL` (the origin printed in the link).

What happens on the link:

1. The SPA is public; unauthenticated visitors land on `/login`.
2. `GET /auth/connect/<code>` is handled by the main server process
   (`server/src/features/auth/pairing-link.ts`). A real navigation redeems the
   code, sets an `HttpOnly`, `SameSite=Lax`, port-scoped cookie
   (`muzzle_session_<port>`) holding the domain session token and redirects to
   `/clients`.
3. Link previews (`Accept: text/html` without `Sec-Fetch-Mode: navigate`) get a
   "open in a browser" page and do not spend the code. `HEAD` never spends it.
4. The cookie authenticates `/api` and `/ws/admin` directly
   (cookie → Bearer → Basic); page JavaScript never sees the token. Cross-site
   mutations carrying a cookie are blocked by an Origin check.
5. Logout revokes the session and clears the cookie.

A malformed, expired, or already-used link redirects to
`/login?pairing=expired` (or `invalid`) and the page explains how to mint a new
one.

## API

The pages call the real server API:

| Method | Path                         | Description                               |
| ------ | ---------------------------- | ----------------------------------------- |
| GET    | `/api/health`                | Public health probe                       |
| GET    | `/api/auth/session`          | Current session (`401` when signed out)   |
| POST   | `/api/auth/logout`           | Revokes the session and clears the cookie |
| GET    | `/api/enclaves`              | Enclaves                                  |
| POST   | `/api/enclaves/build`        | Builds a client artifact                  |
| GET    | `/api/enclaves/:id/download` | Downloads the artifact                    |
| GET    | `/api/secrets`               | Secrets with `plain` / `inject` / `rest`  |

`POST /api/auth/login` still exists for CLI and mobile clients, but this console
does not use it.

## Layout

```text
src/
├── index.html            # HTML shell and script entry
├── frontend.tsx          # React entry point
├── App.tsx               # auth gate, routing, toasts
├── api.ts                # typed fetch client (cookie-authenticated)
├── icons.tsx             # inline icon set and logo
├── format.ts             # date / byte / token helpers
├── index.css             # design system and responsive layout
├── shared/types.ts       # API types shared by client and server
├── components/           # shell, dialog, toasts, table primitives
├── pages/                # Login (pairing guidance), Clients, Secrets
├── fonts/                # self-hosted Inter and JetBrains Mono subsets
└── logo.svg
```

`web/dist` is a build artifact; delete it freely and rebuild.
