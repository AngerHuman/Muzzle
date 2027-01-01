# Muzzle Web Console

React 19 SPA for Muzzle: exclaves, the secrets vault, external sources, the
ops log and the sudo gate, behind a pairing-only sign-in flow. It has no
server of its own.

## Pages

The shell routes (`src/shared/routes.ts`) are:

| Route       | Page     | What it does                                                                                                                                                                                                                              |
| ----------- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/login`    | Login    | pairing-code sign-in                                                                                                                                                                                                                      |
| `/exclaves` | Exclaves | list, build, download, revoke; the detail dialog shows session history (`GET /api/exclaves/:id/sessions`), live presence and the **sudo gate section**; stat cards on top                                                                 |
| `/secrets`  | Secrets  | vault inventory: create/edit/delete secrets, `plain` / `inject` / `browser` modes, bindings to sources; stat cards on top                                                                                                                 |
| `/sources`  | Sources  | external secret sources: kinds, create/edit, probe, sync                                                                                                                                                                                  |
| `/logs`     | Logs     | the unified **flight recorder**: one chronological, filterable, live-updating ledger over ops log + sudo request history (lifecycle RPCs fold into one row per request), with an inspector drawer, pause buffer and deep-linkable filters |
| `/browser`  | Browser  | live browser sessions + the operator live view / exclusive takeover (`BrowserPage` + `BrowserLiveModal`; HITP Phase 1)                                                                                                                    |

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

## Themes

The console ships a dark theme, a light theme, and a `system` mode (the
default) that follows the OS `prefers-color-scheme` live, falling back to dark
when `matchMedia` is unavailable.

- **Switching:** on wide viewports (≥ 1024px) a labeled segmented System /
  Light / Dark control sits in the topbar next to the Zero-exposure badge; the
  System button's tooltip and accessible name include the currently resolved
  theme. Below 1024px — and always on the login page, where the switcher sits
  in normal flow above the card — a labeled menu button (current theme icon +
  label + caret) opens a popover of direct choices with check state; the
  System row shows the resolved theme, e.g. "System (Dark)". The menu supports
  ArrowUp/Down/Home/End/Escape, closes on outside clicks, and returns focus to
  the trigger. There is no global keyboard shortcut: browser/OS-reserved
  chords are unreliable, and the visible control is the primary path.
- **Persistence:** the preference is stored in `localStorage` under the key
  `muzzle.theme` (`"system" | "light" | "dark"`, default `"system"`). All
  storage access is wrapped in try/catch, so private browsing never breaks the
  UI. Changes sync across tabs via the `storage` event.
- **Announcements:** a polite live region announces explicit user selections
  only; live OS flips and cross-tab syncs apply silently.
- **Flash-free boot:** a synchronous inline script in `src/index.html`'s
  `<head>` reads the stored preference before first paint and sets
  `data-theme`, `data-theme-pref`, `color-scheme` and the meta `theme-color` on
  `<html>`, so there is no white flash in dark mode or dark flash in light
  mode. `src/hooks/useTheme.ts` applies exactly the same logic at runtime —
  keep the two in sync when changing either. The boot script also paints an
  inline `<html>` background for an exact first paint; `useTheme` removes that
  inline style once mounted (CSS `html { background: var(--bg) }` takes over),
  so the `@media print` light tokens always win when printing.
- **Architecture:** `src/index.css` is an import-only entry point that pulls in
  `src/styles/*.css` in cascade order (tokens, primitives, shell, data,
  controls, dialogs/forms, login, feedback, responsive, form extras, exclaves,
  Logs, theme, print).
  `src/styles/tokens.css` defines Tier 1 base tokens in `:root` (dark) and
  `:root[data-theme="light"]`, Tier 2 derived tokens computed once
  via `color-mix(in oklch, …)` from the Tier 1 values, and one set of component
  rules that only reference tokens. There are no per-component theme overrides,
  no duplicated stylesheets and no `filter: invert()` hacks; `color-scheme` on
  `:root` aligns native selects, scrollbars and form controls with the theme.
  (Documented exceptions: the light palette retunes a few derived values whose
  mix percentage is itself theme data — scrollbar thumbs, row hover and text
  selection — via theme-scoped token values, since the dark defaults are
  invisible on white.)
  `src/theme-tokens.test.ts` enforces the contract (zero raw color literals
  outside the token/print blocks) and asserts WCAG contrast ratios for the
  critical token pairs in both palettes.
- **Accessibility:** a skip-to-main-content link, a unified `:focus-visible`
  ring (single strong indicator on inputs/selects), `aria-pressed` segmented
  buttons and an `aria-haspopup` menu with `menuitemradio` rows, polite
  live-region announcements for explicit selections only, a focus-trapped
  mobile navigation drawer (Escape closes, focus returns to the trigger,
  background inert), a global `prefers-reduced-motion` guard, a
  `.theme-switching` transition suppressor during flips, `forced-colors`
  support for the active theme option, and `@media print` rules that force
  light surfaces, hide the interactive chrome and print the full ledger.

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

| Method         | Path                                                    | Description                                                                                                         |
| -------------- | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------- |
| GET            | `/api/health`                                           | Public health probe; the console reads `version`/`commit` from it, never from the bundle                            |
| GET            | `/api/auth/session`                                     | Current session (`401` when signed out)                                                                             |
| POST           | `/api/auth/pair/redeem`                                 | Pairing code → `muzzle_session` cookie (login)                                                                      |
| POST           | `/api/auth/logout`                                      | Revokes the session and clears the cookie                                                                           |
| GET            | `/api/exclaves`                                         | Exclaves                                                                                                            |
| POST           | `/api/exclaves/build`                                   | Builds an exclave artifact                                                                                          |
| GET            | `/api/exclaves/:id/download`                            | Downloads the artifact                                                                                              |
| POST           | `/api/exclaves/:id/revoke`                              | Revokes the exclave (closes its live session)                                                                       |
| DELETE         | `/api/exclaves/:id`                                     | Hard-deletes the exclave                                                                                            |
| GET            | `/api/exclaves/:id/sessions`                            | Session history of one exclave (detail dialog)                                                                      |
| GET            | `/api/secrets` · POST `/api/secrets`                    | Vault list / create (`409` on duplicate)                                                                            |
| PATCH · DELETE | `/api/secrets/:id`                                      | Edit / delete one secret                                                                                            |
| GET            | `/api/logs?exclaveId=&method=&status=&before=&limit=`   | Ops log, newest first (default limit 200, max 1000); live tail rides `/ws/admin`                                    |
| GET            | `/api/sources` · POST `/api/sources`                    | External sources list / create                                                                                      |
| GET            | `/api/sources/kinds`                                    | Supported source kinds and their config                                                                             |
| PATCH          | `/api/sources/:id`                                      | Rename / change default modes                                                                                       |
| POST           | `/api/sources/:id/sync`                                 | Import + reconcile all items the source reports                                                                     |
| POST           | `/api/sources/:id/probe` · GET `/api/sources/:id/items` | Probe a source / inspect its items                                                                                  |
| GET            | `/api/stats`                                            | Aggregate stats (admin)                                                                                             |
| GET            | `/api/sessions?exclaveId=&active=&limit=`               | Session list across exclaves (default limit 100)                                                                    |
| PATCH          | `/api/exclaves/:id/sudo`                                | Sudo gate: `{enabled?}` (policy only `always`; `409` revoked/non-Linux; bootstrap enable pre-execd allowed)         |
| POST           | `/api/exclaves/:id/sudo/revoke`                         | Revoke the gate: `{killInFlight?}` → `{revoked, pushed}`                                                            |
| GET            | `/api/sudo/requests?exclaveId=&status=&before=&limit=`  | Sudo audit history, newest first (opaque `before` cursor → `nextBefore`; `limit` ≤ 200)                             |
| GET            | `/api/sudo/requests?requestId=`                         | One full audit record (the only surface with the complete `args` argv; list rows carry `argsCount` + `argsPreview`) |
| GET            | `/api/sudo/rotation-status?kid=`                        | Grant-key rotation gate over the enabled exclaves' `pinnedGrantKids`                                                |
| WS             | `/ws/admin`                                             | Live admin event tail (logs page)                                                                                   |
| GET            | `/api/browser/sessions`                                 | Browser session list (`listBrowserSessions`) — metadata-only projection with takeover state                         |
| POST           | `/api/browser/sessions/:id/live-ticket`                 | Mint a single-use 30 s live-view ticket (`createBrowserLiveTicket`)                                                 |
| POST           | `/api/browser/sessions/:id/takeover/claim`              | Claim exclusive operator control (`claimBrowserTakeover`) → leaseId                                                 |
| POST           | `/api/browser/sessions/:id/takeover/release`            | Release control back to the agent (`releaseBrowserTakeover`)                                                        |
| WS             | `/ws/browser/sessions/:id/live`                         | Live-view relay for `BrowserLiveModal` (binary JPEG frames + JSON control)                                          |

`POST /api/auth/login` still exists for CLI and mobile clients, but this console
does not use it. The full admin REST contract is in `server/README.md`.

## Sudo UI

Two surfaces, both driven by the admin REST/WS above (server side:
`server/src/features/sudo/`; host side: [`docs/ops/sudo-execd.md`](../docs/ops/sudo-execd.md)):

- **The gate** — `SudoGateSection` inside the exclave detail dialog
  (`/exclaves` → exclave → Sudo): a posture badge from the attested
  `muzzle-execd` posture, the «Allow sudo» toggle, «Revoke & Kill», and one
  copyable, **secret-free** command `sudo ./muzzle-mcp --sudo-gate --allow-uid <uid>`:
  the installer mints its own single-use download token over the embedded mTLS
  credentials (canonical flow: `docs/design/sudo-gate.md` §2.1), so nothing is
  minted, copied or expired in the Console. Enabling before the executor is
  installed (bootstrap) is allowed — grants stay fail-closed until the posture
  arrives; non-Linux targets and revoked exclaves get an explicit caption
  instead of a dead toggle. Live `exclave.updated` events keep the section in sync.
- **The history** — `/logs` is one unified chronological feed over both
  sources: `GET /api/logs` (ops) and `GET /api/sudo/requests` (sudo
  lifecycle), merged client-side newest-first with a 2 000-row ceiling.
  Sudo lifecycle RPCs (`sudo.request`/`sudo.report`) fold into
  the single rich row their sudo request record owns (positive claim by
  `requestId`, or exclave + command within ±2 s for a keyless request);
  failed `sudo.request` ops and `sudo.execdDownloadToken` always stay
  visible. (0.10.0 PR 2 retired `sudo.status` — the operation lifecycle is
  read through the operations plane, and `GET /api/sudo/requests` keeps its
  shape with the status values mapped from the operation statuses.) Filters: category pills and instant search refine the loaded rows
  in place; exclave, method and the outcome routing (pending/denied/revoked/
  expired skip ops and query sudo `status`; ok/err route ops `status`) ride
  the REST reads and the `logs.watch` frame. «Load older» pages both sources
  from their own cursors (200/page); while the ops source still has older
  pages, sudo rows older than the ops horizon are hidden and counted. The
  list carries only `argsCount` + `argsPreview` (F63); the inspector drawer
  fetches the full record — including the complete `args` argv — with
  `GET /api/sudo/requests?requestId=<id>` (skipped when the row has no args).
  Live tail: `logs.entry` rows append in place; `operation.created`/
  `operation.updated` events for `sudo.exec` operations (which replace the
  retired `sudo.resolved` nudge) and live `sudo.request`/`sudo.report` ops
  trigger a debounced silent sudo re-read so a row mutates in place. The hub
  emits an operation event on every lifecycle transition (create, decide,
  claim, cancel, expiry, revoke — the sync `always` mint too), so denials,
  revocations and expiries of a pending row reach the console live. Pausing the tail (button, `p`, or scrolling past
  ~120px) buffers unique events with an exact count; filters and the
  inspection deep-link live in the URL (`/logs?family=sudo&inspect=sudo:…`).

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
├── index.css             # stylesheet entry point (imports src/styles/* in cascade order)
├── styles/               # design system and responsive layout modules
├── shared/               # routes, API types, admin WS live tail
├── components/           # shell, dialogs, toasts, table primitives
├── pages/                # Login, Exclaves, Secrets, Sources, Logs
├── hooks/                # useAsync, useAction, useConfirmDelete, useTheme
├── fonts/                # self-hosted Inter and JetBrains Mono subsets
└── logo.svg
```
