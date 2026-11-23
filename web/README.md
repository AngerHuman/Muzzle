# Muzzle Web Console

React + Bun web UI for Muzzle. It manages MCP **clients** and **secrets** and is
served by the same Bun process as a small mock API.

The backend from the MVP roadmap is not wired up yet: all clients, secrets,
builds and downloads come from an in-memory mock store. The HTTP contract is
kept close to the planned API so the UI can switch to the real server later.

## Run

```bash
# from the repository root
bun install
bun --cwd web dev      # full-stack dev server with HMR
bun --cwd web start    # production server
bun --cwd web build
```

Or run the same scripts from `web/` after the root install.

The dev server listens on `PORT` (default `3000`). The console is available at
<http://localhost:3000> and redirects unauthenticated visitors to the sign-in
screen.

## Authentication

The auth model follows the OpenCode WebUI approach (V2): a single server-wide
password, a public SPA shell, pairing links, and protected API routes backed by
an HttpOnly session cookie. The deliberate improvements over the OpenCode
implementation are a logout endpoint, per-session server-side storage with
instant revoke, a login rate limit, constant-time password comparison,
`SameSite=Strict`, and an `Origin` / `Sec-Fetch-Site` check on state-changing
requests.

- Password source: `MUZZLE_WEB_PASSWORD`.
- Development without the variable: the demo password is `muzzle`, and it is
  printed in the server banner.
- Production without the variable: a random password is generated and printed
  once in the server banner.
- Cookie: `muzzle_session_<port>` (port suffix prevents collisions when several
  local instances share a host), `HttpOnly`, `SameSite=Strict`, 12-hour TTL,
  `Secure` when the request arrives over HTTPS or `X-Forwarded-Proto: https`.
- Login rate limit: 8 failed attempts per IP per minute, then `429` with
  `Retry-After`.
- Public routes: the SPA shell, `/api/auth/login`, `/api/auth/session`, and
  `/auth/connect/:code`. `/api/auth/pair` requires a session or Basic auth.
  Everything under `/api/clients` and `/api/secrets` returns `401` without a
  valid session.

### Pairing links

Like OpenCode, the preferred browser login is a single-use link. Generate one
from the machine running the gateway:

```bash
MUZZLE_WEB_PASSWORD=... bun run pair
# or from the repo root: bun run pair:web
```

`bun run pair` calls `POST /api/auth/pair` using HTTP Basic auth
(`muzzle:<password>`) and prints a link valid for five minutes. Opening it in a
browser consumes the code, sets the session cookie and redirects to `/clients`.
The link is single-use. The Basic flow is intentionally limited to issuing the
pairing link, not exposed to the rest of the API.

Not implemented yet: persistent session storage in SQLite and reverse-proxy
aware refresh tokens. The current store is intentionally in-memory like the
rest of the mock API.

## Mock API

| Method | Path                        | Description                                             |
| ------ | --------------------------- | ------------------------------------------------------- |
| GET    | `/api/health`               | Public health probe                                     |
| GET    | `/api/auth/session`         | Current session (`401` when signed out)                 |
| POST   | `/api/auth/login`           | `{ password }` → sets the session cookie                |
| POST   | `/api/auth/logout`          | Revokes the session and clears the cookie               |
| POST   | `/api/auth/pair`            | Issues a single-use pairing link (session or Basic)     |
| GET    | `/auth/connect/:code`       | Consumes the link, sets cookie, redirects to `/clients` |
| GET    | `/api/clients`              | Seeded clients                                          |
| POST   | `/api/clients/build`        | Validates the form and creates a client                 |
| GET    | `/api/clients/:id/download` | Downloads the mock artifact as an attachment            |
| GET    | `/api/secrets`              | Seeded secrets with `plain` / `inject` / `rest` flags   |

`POST /api/clients/build` accepts:

```json
{
  "name": "hermes-anime",
  "baseUrl": "http://192.168.1.100",
  "port": 8081,
  "target": "bun-linux-x64"
}
```

The build is simulated for ~0.9 s and the browser downloads a JSON manifest
named `muzzle-<name>-<token-suffix>.json`. It contains the generated token, the
target and the server URL, and is marked `"mock": true`. The production build
will return a compiled binary with the token embedded, matching
`server/src/builder` and `clients/basic/build.sh`.

## Layout

```text
src/
├── index.ts              # Bun.serve routes: SPA + mock API
├── index.html            # HTML shell
├── frontend.tsx          # React entry point
├── App.tsx               # auth gate, routing, toasts
├── api.ts                # typed fetch client
├── icons.tsx             # inline icon set and logo
├── format.ts             # date / byte / token helpers
├── index.css             # design system and responsive layout
├── shared/types.ts       # API types shared by client and server
├── components/           # shell, dialog, toasts, table primitives
├── pages/                # Login, Clients, Secrets
├── server/
│   ├── auth.ts           # sessions, pairing, cookies, rate limit, CSRF checks
│   └── mock.ts           # in-memory store and mock build/artifact helpers
└── fonts/                # self-hosted Inter and JetBrains Mono subsets
```

`scripts/pair.ts` is the CLI helper that prints a pairing link. Mock state lives
in memory and resets when the server restarts.
