# Archive — superseded plans and historical documents

Nothing in this directory describes current behavior. The live docs are indexed in
[`../README.md`](../README.md).

Moved here during the 2026-12 docs cleanup (the motivating audit reports were
removed afterwards — history lives in git):

| File                         | Why it is here                                                                                                            |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `plan-admin-live.md`         | Superseded by `plan-admin-live-rethink.md` and by the design that shipped (REST for pages, socket only for the live tail) |
| `plan-admin-live-rethink.md` | M2.5 plan; the shipped behavior differs from it — kept as a design record                                                 |
| `mcp-2026-plan.md`           | MCP 2026-07-28 research/plan; partly implemented, partly references an external repo                                      |
| `plan-web-frontend.md`       | Frontend refactor plan; references files that no longer exist (`packages/contract`, `scripts/check-web-rules.ts`, …)      |
| `plan-muzzle-validator.md`   | `@muzzle/validator` plan; implemented and merged — kept as a design record                                                |

`protocol-v1.md` (the removed v1 wire) lives here; it is historical — the live
contract is `../design/muzzle-tunnel.md`.
