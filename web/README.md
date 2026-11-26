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

In dev the login page is the SPA itself on the Vite origin
(`http://localhost:5173/login`); it POSTs the code cross-origin to
`http://localhost:8081/api/auth/pair/redeem`, which sets the session cookie on
the **API host** (`localhost:8081`). The SameSite=Lax cookie then travels with
the SPA's cross-port fetches because ports do not split a site. In production
the SPA is served by the Muzzle process itself, so everything is same-origin.
Open the UI on the same host the cookie was set on — the cookie is host-only,
so `127.0.0.1` and `localhost` do not share it.

## Authentication

The browser cannot sign in with a password. The only entry point is a
one-time six-digit pairing code printed in the server banner on startup (and
rotated every 5 minutes) or generated on demand:

```bash
MUZZLE_PASSWORD=... bun run pair
# Pairing code (valid 5 min, single use): 123 456
# Open http://localhost:8081/login in a browser and enter the code.
```

`bun run pair` talks to `POST /api/auth/pair` with HTTP Basic and prints the
code itself, so the URL never depends on the `Host` header the API saw. Useful
environment variables: `MUZZLE_URL` (API origin), `MUZZLE_PASSWORD`,
`MUZZLE_WEB_USERNAME`, `MUZZLE_PUBLIC_URL` (the origin printed in the hint).

What happens on the login page:

1. The SPA is public; unauthenticated visitors land on `/login`.
2. The visitor types the code; the SPA posts it to `POST /api/auth/pair/redeem`.
   On success the server creates the session and sets an `HttpOnly`,
   `SameSite=Lax`, port-scoped cookie (`muzzle_session_<port>`) holding the
   domain session token; the SPA takes the identity from the redeem response
   itself and lands on `/clients` (no second `/api/auth/session` round-trip).
3. A code is single-use and valid for five minutes; a wrong or expired code is
   `401`, and five bad guesses from one IP within a minute are `429` (a global
   burst of 25 failures blocks redeeming for a minute). A cross-origin POST is
   rejected with `403` (login CSRF) without spending the code.
4. The cookie authenticates `/api` and `/ws/admin` directly
   (cookie → Bearer → Basic); page JavaScript never sees the token. Cross-site
   mutations carrying a cookie are blocked by an Origin check.
5. Logout revokes the session and clears the cookie.

## API

The pages call the real server API:

| Method | Path                         | Description                               |
| ------ | ---------------------------- | ----------------------------------------- |
| GET    | `/api/health`                | Public health probe                       |
| GET    | `/api/auth/session`          | Current session (`401` when signed out)   |
| POST   | `/api/auth/pair/redeem`      | Pairing code → session cookie (login)     |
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
