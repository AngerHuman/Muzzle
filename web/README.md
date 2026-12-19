# Muzzle Web Console

React 19 SPA for Muzzle: exclaves, the secrets vault, external sources, the
ops log and the sudo gate, behind a pairing-only sign-in flow. It has no
server of its own.

## Pages

The shell routes (`src/shared/routes.ts`) are:

| Route       | Page     | What it does                                                                                                                                                              |
| ----------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/login`    | Login    | pairing-code sign-in                                                                                                                                                      |
| `/exclaves` | Exclaves | list, build, download, revoke; the detail dialog shows session history (`GET /api/exclaves/:id/sessions`), live presence and the **sudo gate section**; stat cards on top |
| `/secrets`  | Secrets  | vault inventory: create/edit/delete secrets, `plain` / `inject` / `rest` modes, bindings to sources; stat cards on top                                                    |
| `/sources`  | Sources  | external secret sources: kinds, create/edit, probe, sync                                                                                                                  |
| `/logs`     | Logs     | `Ops \| Sudo` tabs: ops log with filters (`exclaveId`, `method`, `status`) and the sudo request history, live tail over `/ws/admin`                                       |

Aggregate stats and the session list are also exposed as admin REST
(`GET /api/stats`, `GET /api/sessions` — see below and `server/README.md`).

## Quick start

The SPA is built into `web/dist` and served by the Muzzle Hub from
`MUZZLE_STATIC_DIR` (default: `web/dist`) with an SPA fallback, so `/exclaves`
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

There is deliberately **no Vite proxy** and no second server process: the SPA talks
to the real server directly over CORS. The dev origin must be allowlisted on the
server (`http://localhost:5173` already is, via the `MUZZLE_CORS_ORIGIN` default;
the CSRF guard also lets allowlisted origins POST with a cookie). The API origin is
injected at dev time as `import.meta.env.VITE_API_BASE` from `MUZZLE_URL` (default
`http://localhost:8081`, see `vite.config.ts`); production builds keep same-origin
relative calls. The process that answers `/api` in dev is the real
production-like server.

In dev the login page is the SPA itself on the Vite origin
(`http://localhost:5173/login`); it POSTs the code cross-origin to
`http://localhost:8081/api/auth/pair/redeem`, which sets the session cookie on the
**API host** (`localhost:8081`). The SameSite=Lax cookie then travels with the
SPA's cross-port fetches because ports do not split a site. In production the SPA
is served by the Muzzle process itself, so everything is same-origin. Open the UI
on the same host the cookie was set on — the cookie is host-only, so `127.0.0.1`
and `localhost` do not share it.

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
   `SameSite=Lax`, host-only cookie **`muzzle_session`** holding the domain
   session token (the server appends a `_<port>` suffix only when the request's
   `Host` header carries an explicit port, so several local instances on one host
   do not clash — `cookieName()` in `server/src/core/cookies.ts`); the SPA takes
   the identity from the redeem response itself and lands on `/exclaves` (no second
   `/api/auth/session` round-trip).
3. A code is single-use and valid for five minutes; a wrong or expired code is
   `401`, and five bad guesses from one IP within a minute are `429` (a global
   burst of 25 failures blocks redeeming for a minute). A cross-origin POST is
   rejected with `403` (login CSRF) without spending the code.
4. The cookie authenticates `/api` and `/ws/admin` directly
   (cookie → Bearer → Basic); page JavaScript never sees the token. Cross-site
   mutations carrying a cookie are blocked by an Origin check.
5. Logout revokes the session and clears the cookie.

## API

The pages call the real server API (`src/api.ts`):

| Method         | Path                                                    | Description                                                                                                                                                             |
| -------------- | ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GET            | `/api/health`                                           | Public health probe; the console reads `version`/`commit` from it, never from the bundle                                                                                |
| GET            | `/api/auth/session`                                     | Current session (`401` when signed out)                                                                                                                                 |
| POST           | `/api/auth/pair/redeem`                                 | Pairing code → `muzzle_session` cookie (login)                                                                                                                          |
| POST           | `/api/auth/logout`                                      | Revokes the session and clears the cookie                                                                                                                               |
| GET            | `/api/exclaves`                                         | Exclaves                                                                                                                                                                |
| POST           | `/api/exclaves/build`                                   | Builds an exclave artifact                                                                                                                                              |
| GET            | `/api/exclaves/:id/download`                            | Downloads the artifact                                                                                                                                                  |
| POST           | `/api/exclaves/:id/revoke`                              | Revokes the exclave (closes its live session)                                                                                                                           |
| DELETE         | `/api/exclaves/:id`                                     | Hard-deletes the exclave                                                                                                                                                |
| GET            | `/api/exclaves/:id/sessions`                            | Session history of one exclave (detail dialog)                                                                                                                          |
| GET            | `/api/secrets` · POST `/api/secrets`                    | Vault list / create (`409` on duplicate)                                                                                                                                |
| PATCH · DELETE | `/api/secrets/:id`                                      | Edit / delete one secret                                                                                                                                                |
| GET            | `/api/logs?exclaveId=&method=&status=&before=&limit=`   | Ops log, newest first (default limit 200, max 1000); live tail rides `/ws/admin`                                                                                        |
| GET            | `/api/sources` · POST `/api/sources`                    | External sources list / create                                                                                                                                          |
| GET            | `/api/sources/kinds`                                    | Supported source kinds and their config                                                                                                                                 |
| PATCH          | `/api/sources/:id`                                      | Rename / change default modes                                                                                                                                           |
| POST           | `/api/sources/:id/sync`                                 | Import + reconcile all items the source reports                                                                                                                         |
| POST           | `/api/sources/:id/probe` · GET `/api/sources/:id/items` | Probe a source / inspect its items                                                                                                                                      |
| GET            | `/api/stats`                                            | Aggregate stats (admin)                                                                                                                                                 |
| GET            | `/api/sessions?exclaveId=&active=&limit=`               | Session list across exclaves (default limit 100)                                                                                                                        |
| PATCH          | `/api/exclaves/:id/sudo`                                | Sudo gate: `{enabled?}` (v1 policy only `always`; `409` for a revoked exclave or non-Linux target — enabling before execd is installed, the bootstrap flow, is allowed) |
| POST           | `/api/exclaves/:id/sudo/revoke`                         | Revoke the gate: `{killInFlight?}` → `{revoked, pushed}`                                                                                                                |
| GET            | `/api/sudo/requests?exclaveId=&status=&before=&limit=`  | Sudo audit history, newest first (opaque `before` cursor → `nextBefore`; `limit` ≤ 200)                                                                                 |
| GET            | `/api/sudo/requests?requestId=`                         | One full audit record (the only surface with the complete `args` argv; list rows carry `argsCount` + `argsPreview`)                                                     |
| GET            | `/api/sudo/rotation-status?kid=`                        | Grant-key rotation gate over the enabled exclaves' `pinnedGrantKids`                                                                                                    |
| WS             | `/ws/admin`                                             | Live admin event tail (logs page)                                                                                                                                       |

`POST /api/auth/login` still exists for CLI and mobile clients, but this console
does not use it. The full admin REST contract is in `server/README.md`.

## Sudo UI

Two surfaces, both driven by the admin REST/WS above (server side:
`server/src/features/sudo/`; host side: [`docs/ops/sudo-execd.md`](../docs/ops/sudo-execd.md)):

- **The gate** — `SudoGateSection` inside the exclave detail dialog
  (`/exclaves` → exclave → Sudo): a posture badge from the exclave's attested
  `muzzle-execd` posture (`hostId`, pinned grant kids; Refresh re-reads it via
  resync/REST), the «Allow sudo» toggle, «Revoke & Kill», and one copyable,
  **secret-free** command `sudo ./muzzle-mcp --sudo-gate --allow-uid <uid>`.
  The installer mints its own single-use download token over the binary's
  embedded mTLS credentials, so there is nothing to mint, copy or expire here.
  There is no `allowedBins` editor and no host-setup snippets, because the host
  has no command allowlist. Non-Linux targets, revoked exclaves and an attested
  non-Linux posture each get an explicit caption instead of a dead toggle;
  enabling before the executor is installed (the bootstrap flow) is allowed —
  grants stay fail-closed server-side until the posture arrives. Live
  `exclave.updated` events keep the section in sync.
- **The history** — the `Sudo` tab of `/logs`: every `sudo_requests` row via
  `GET /api/sudo/requests` (newest first, filters by exclave and status,
  «Load older» over the opaque cursor, a 2 000-row ceiling in the browser).
  The list carries only `argsCount` + `argsPreview` (F63); opening a row
  fetches the full record — including the complete `args` argv — with
  `GET /api/sudo/requests?requestId=<id>`. Silent first-page refreshes ride the
  minimal `sudo.resolved {id, status}` admin nudge. The panel mounts lazily;
  the Ops tab stays mounted underneath, so its loaded rows and live tail
  survive the switch.

## Build & deploy

```bash
bun run build:web    # rm -rf dist && bun build src/index.html → web/dist (minified, sourcemap, browser target)
```

`web/dist` is a build artifact served by the Muzzle process on the same origin
(`MUZZLE_STATIC_DIR`); delete it freely and rebuild. In dev, `bun run dev:web`
runs Vite on `:5173` instead (CORS + `VITE_API_BASE`, no proxy — see above).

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
├── shared/               # routes, API types, admin WS live tail
├── components/           # shell, dialogs, toasts, table primitives
├── pages/                # Login, Exclaves, Secrets, Sources, Logs
├── hooks/                # useAsync, useAction, useConfirmDelete
├── fonts/                # self-hosted Inter and JetBrains Mono subsets
└── logo.svg
```
