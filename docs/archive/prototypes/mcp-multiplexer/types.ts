/**
 * Shared multiplexer types.
 *
 * `ListenResult` is the outcome of the injected `listen(socketPath)` callback
 * that `electRole` uses to atomically claim the socket (design:
 * docs/design/mcp-multiplexer.md §3.2). The listener itself is created by the
 * server module, because `Bun.listen` fixes its handlers at bind time — the
 * election only inspects the result.
 */
export type ListenResult = { ok: true } | { ok: false; code: string; error: string };
