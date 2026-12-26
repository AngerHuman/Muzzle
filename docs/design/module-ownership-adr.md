# ADR: Module ownership map — Navigator, exclave client, Hub browser

Ticket `9dc6e` (Muzzle 0.9.12 structural splits). Status: **adopted**. This ADR
records the final module ownership map after the 0.9.12 decompositions
(`6f274` SessionService extraction, `fd6e5` egress-ingress split, `13c4b`
EgressManager split, `2d9ab` TcpApi split, `8e4e5` Hub browser decomposition)
and the F22 canonical registries (`7af39` client READY pool, `c849c` ingress
connections). It changes no behavior and no wire contract; it records where
each responsibility lives so future changes have one place to look.

## Context

The 0.9.12 splits moved mutable state out of module scope into constructor-
injected services and canonical iterable registries, and split the four
largest modules along their natural seams. Without a written ownership map
the seams erode silently: a registry creeps back to module scope, a counter
is hand-mutated again, or a lower module starts importing its facade. The
boundary gates (`navigator/src/architecture.test.ts`,
`clients/basic/src/architecture.test.ts`, `server/test/architecture.test.ts`,
`scripts/check-boundaries.test.ts`) enforce the import-direction and
no-manual-state rules mechanically; this ADR is the human-readable map they
guard.

## Decision

### Navigator (`navigator/src`)

| Module                         | Owns                                                                                                                                                                                                                                                                                                |
| ------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `main.ts`                      | Composition root. Env parsing, construction of `ArtifactStore`, `EgressIngress`, `ProfileStore`, `SessionService`, and `startControlApi` wiring. The only module that constructs the root objects; startup ordering (ingress binds before the control API serves).                                  |
| `control-api.ts`               | The HTTPS control edge (:9300): routes, bearer auth, request DTO validation. Depends on the `SessionService` facade (constructor-injected, required) plus the error/log contracts from `sessions.ts`; never on the data plane.                                                                      |
| `session-service.ts`           | `SessionService` facade. Owns ALL mutable session registries (live sessions, closed recordings, control media streams, in-flight opens) as instance state; constructor-injected `EgressIngress`/`ArtifactStore`/`ProfileStore` via `SessionServiceDeps`. No module-level mutable state, no setters. |
| `sessions.ts`                  | Low-level browser operations (launch, navigate, snapshot, act, fill) and the shared error/log contracts. Downward imports only; no module-level mutable registries (scalar test-seam tunables excepted).                                                                                            |
| `egress-ingress.ts`            | `EgressIngress` facade for the :9444 data plane. Composes the `egress/*` modules and exposes the pool/media/grant surface to `SessionService`; no control-plane imports.                                                                                                                            |
| `egress/acceptor.ts`           | The raw TCP listener and the phase-1 HTTP server (READY parking) of the ingress.                                                                                                                                                                                                                    |
| `egress/conn-registry.ts`      | Canonical iterable ingress connection registry (F22). The single source of truth for every live connection book; `preTlsCount`/`preAuthCount` derive from it.                                                                                                                                       |
| `egress/session-pool.ts`       | Per-session ingress state: READY pool, active/pending/media streams, waiters, grant expiry and media-retention timers, revoked-id tombstones. Pool counts derive here.                                                                                                                              |
| `egress/connect-negotiator.ts` | Phase 2: claims a parked READY socket and negotiates the CONNECT.                                                                                                                                                                                                                                   |
| `egress/media-handler.ts`      | The header-only `GET /media/artifacts/:id` binary download path.                                                                                                                                                                                                                                    |

Dependency direction (enforced by `navigator/src/architecture.test.ts`):
`main` → `{control-api, session-service, egress-ingress, stores}`;
`control-api` → `session-service` (+ `sessions` error/log contracts);
`session-service` → `sessions`, `egress-ingress` (injected types), leaf
helpers; `egress-ingress` → `egress/*`; `egress/*` → siblings and the
`artifact-store` type only, never the control plane, the facade or `main`;
`sessions` → leaf helpers only. No import cycles.

Lifecycle / timer / counter ownership (Navigator):

- Mutable session registries and the browser launch config:
  `SessionService` instance state; `configureBrowserLaunch` is called once
  from `main.ts` after construction.
- Ingress per-session state, grant-expiry and media-retention timers:
  `egress/session-pool.ts`.
- Ingress connection phase state and the pre-TLS/pre-auth counts:
  derived in `egress/conn-registry.ts` by iterating the canonical book set;
  no manual counters anywhere else.
- READY pool / stream counts: derived in `egress/session-pool.ts`.
- Artifact bytes: `ArtifactStore` (session-scoped RAM store), constructed in
  `main.ts`, injected into `EgressIngress` and `SessionService`, served by
  `egress/media-handler.ts`.
- Persistent profiles: `ProfileStore`, constructed in `main.ts`, injected
  into `SessionService`.

### Exclave client (`clients/basic/src`)

| Module                        | Owns                                                                                                                                                                                                                                                                            |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `api/index.ts`                | The `Api` interface barrel and the API error classes. Imported by the facade and the helpers; imports no `tcp-*` module.                                                                                                                                                        |
| `api/tcp.ts`                  | `TcpApi` public facade. Method signatures are the stable contract; composes the helpers below.                                                                                                                                                                                  |
| `api/tcp-ops-transport.ts`    | The ops transport engine: one OP per call, RESULT/ERROR matched by `opId`, F05 deadlines from `@muzzle/protocol/op-deadlines`.                                                                                                                                                  |
| `api/tcp-browser-results.ts`  | `browser.*` result parsers; validates wire results with `@muzzle/validator` DTOs (including `EgressGrantDto`).                                                                                                                                                                  |
| `api/tcp-egress-lifecycle.ts` | Egress lifecycle coordinator: the per-session `EgressManager` registry, grant validation + fail-closed tunnel startup, close coordination, the download-descriptor cache, artifact-fetch delegation. GRANT SECRECY owner; the only api module that imports `../egress/manager`. |
| `egress/manager.ts`           | `EgressManager` public facade; READY-pool refill/backoff/stop lifecycle timers; composes the split modules.                                                                                                                                                                     |
| `egress/pool-registry.ts`     | Canonical iterable pool registry (F22). The only module that mutates pool entry phases; `availableCount`/`pendingCount` derive from its entries.                                                                                                                                |
| `egress/phase1-dialer.ts`     | The pinned-TLS ingress dial (SPKI pin against the grant) and the phase-1 `POST /egress/ready` upgrade.                                                                                                                                                                          |
| `egress/phase2-connect.ts`    | Per-socket CONNECT serving: port re-check, full A/AAAA resolution, non-public denial, dial of the validated IPs only.                                                                                                                                                           |
| `egress/policy-dialer.ts`     | Single owner of the egress target invariants (port membership, public-IP rule; deliberately no domain allowlist).                                                                                                                                                               |
| `egress/artifact-fetch.ts`    | Media artifact `GET` over a fresh pinned-TLS connection with the session grant.                                                                                                                                                                                                 |
| `egress/env.ts`               | The `MUZZLE_EGRESS_*` env knobs.                                                                                                                                                                                                                                                |
| `egress/utils.ts`             | Small shared helpers of the egress tree.                                                                                                                                                                                                                                        |

Dependency direction (enforced by `clients/basic/src/architecture.test.ts`):
the egress tree is self-contained (deployed standalone in the browser-e2e
image — no `../` imports, see `e2e/browser/Dockerfile`); inside it,
`manager.ts` is the facade on top and no other egress module imports it;
inside `api/`, no `tcp-*` helper imports the `tcp.ts` facade, and the
api → egress edge lives only in `tcp-egress-lifecycle.ts`. No import cycles
among the api and egress modules.

Lifecycle / timer / counter ownership (client):

- Pool refill/backoff/stop timers: `egress/manager.ts`.
- Pool entry phase state and all pool counts: `egress/pool-registry.ts`
  (derived by iterating canonical entries; never hand-mutated elsewhere).
- Per-session manager registry, download-descriptor cache, grant handling:
  `api/tcp-egress-lifecycle.ts`.
- Op deadlines/retry: `api/tcp-ops-transport.ts` per
  `@muzzle/protocol/op-deadlines`.
- Composition root: `clients/basic/src/index.ts` constructs `TcpApi` and
  wires the tools/MCP surface.

### Hub browser (`server/src/features/browser`)

| Module                   | Owns                                                                                                                                                                                                                                        |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `service.ts`             | `BrowserService`: the browser session registry (bound to the calling exclave AND the Hub tunnel session), per-session egress grant issuance (256-bit token, grant expiry, Hub boot id, navigator ingress endpoint + SPKI pin), health/caps. |
| `profile-coordinator.ts` | Every profile-registry responsibility: the profile lock (`activeProfileIds`), revocation tombstones, profile row resolution/creation, idle-TTL touch.                                                                                       |
| `repository.ts`          | Every SQL statement touching the Phase 1 profile tables (`browser_profiles` / `browser_profile_secrets`).                                                                                                                                   |
| `ops.ts`                 | The agent-facing `browser.*` op handlers (action-only surface: open/navigate/snapshot/act/fill_secret/screenshot/close).                                                                                                                    |
| `ops-validation.ts`      | The op parameter DTOs (`@muzzle/validator`).                                                                                                                                                                                                |
| `ops-audit.ts`           | The sanitized outcome observations and the one audit policy object shared by every `browser.*` method.                                                                                                                                      |
| `navigator-client.ts`    | The Hub-side HTTP(S) client of the navigator control API (bearer token, CA-pinned cert, relay).                                                                                                                                             |
| `navigator-dto.ts`       | The navigator control-API wire contract: request/response shapes, DTO classes and type guards.                                                                                                                                              |
| `error-catalog.ts`       | The single owner of every agent-facing browser error text.                                                                                                                                                                                  |
| `routes.ts`              | The operator-admin artifact relay routes.                                                                                                                                                                                                   |
| `fill-policy.ts`         | `fill_secret` policy and secret resolution.                                                                                                                                                                                                 |
| `index.ts`               | The public barrel — the only cross-feature entry point.                                                                                                                                                                                     |

Lifecycle / timer / counter ownership (Hub browser):

- Session registry and grant expiry: `service.ts`.
- Profile lock, tombstones, idle-TTL: `profile-coordinator.ts`.
- SQL: `repository.ts` only (the server architecture gate's layer rule).
- Op dispatch and audit: `ops.ts` + `ops-audit.ts`.
- Navigator transport and wire DTOs: `navigator-client.ts` +
  `navigator-dto.ts`.

## Enforcement

- `navigator/src/architecture.test.ts` — navigator boundary rules: data plane
  never imports the control plane/facade/`main`; `sessions.ts` stays
  downward; the facade and the edge depend on each other only through the
  `SessionService` contract; no setter-based injection; no module-level
  mutable registries; `main.ts` is the only composition root; no manual
  pre-F22 counters outside the canonical registries; no import cycles.
- `clients/basic/src/architecture.test.ts` — client boundary rules: egress
  tree self-containment; facades on top (`manager.ts`, `tcp.ts`); the
  api → egress edge concentrated in `tcp-egress-lifecycle.ts`; no manual
  pre-F22 pool counters outside `pool-registry.ts`; no import cycles.
- `server/test/architecture.test.ts` — feature/layer rules, including the
  browser feature's `routes → service → repository` layering and the
  SQL-only-in-`repository.ts` rule.
- `scripts/check-boundaries.test.ts` — repo-wide package boundaries,
  including the egress tree self-containment packaging rule.

All gates scan imports with `Bun.Transpiler.scanImports` including type-only
imports and re-exports, so the rules hold for types exactly as for runtime
code.

## Consequences

- New mutable state must land in the owning module named above; a new
  cross-module import must respect the direction rules, or this ADR and the
  gates must be updated deliberately in the same change.
- The wire contracts are unchanged by this ADR:
  `docs/design/navigator-egress-transport.md` remains the canonical home of
  the egress wire protocol and cross-references this document for module
  ownership only.
