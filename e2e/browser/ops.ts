/**
 * Op-round-trip helpers for the browser e2e suite (e2e/browser.e2e.ts), built
 * on the wire client's callOp.
 *
 * Recording contract: the suite's ctx.opResponses array is a secret-leak audit
 * trail — every CHECKED op answer frame is appended to it so the leak tests
 * can scan the whole conversation. The helpers here (op / okOp / errOp /
 * errCodeOp) always record; best-effort calls (cleanup, diagnostics, polling
 * snapshots) deliberately keep using callOp directly and record nothing — see
 * the intentional no-record exclusions in browser.e2e.ts. Never route a
 * best-effort call through these helpers: they record and assert.
 */
import { expect } from "bun:test";
import { type CallOpOptions, callOp, type OpReply, type WireConn } from "./wire";

/** The suite's audit-trail sink (wired to ctx.opResponses in beforeAll). */
type AuditSink = (raw: string) => void;
let audit: AuditSink = () => {};

/** Wire the secret-leak audit trail into the helpers (mirrors setHubToken). */
export function setAuditSink(sink: AuditSink): void {
  audit = sink;
}

/**
 * One op round-trip, recorded in the audit trail. No outcome assertion — for
 * calls whose result the caller inspects or asserts itself (in its own order).
 */
export async function op(
  conn: WireConn,
  method: string,
  params: Record<string, unknown> = {},
  options: CallOpOptions = {},
): Promise<OpReply> {
  const reply = await callOp(conn, method, params, options);
  audit(reply.raw);
  return reply;
}

/** Recorded op round-trip that must succeed; the raw frame rides the failure message. */
export async function okOp(
  conn: WireConn,
  method: string,
  params: Record<string, unknown> = {},
  options: CallOpOptions = {},
): Promise<OpReply> {
  const reply = await op(conn, method, params, options);
  expect(reply.ok, reply.raw).toBe(true);
  return reply;
}

/** Recorded op round-trip that must fail (asserts ok = false, any error). */
export async function errOp(
  conn: WireConn,
  method: string,
  params: Record<string, unknown> = {},
  options: CallOpOptions = {},
): Promise<OpReply> {
  const reply = await op(conn, method, params, options);
  expect(reply.ok, reply.raw).toBe(false);
  return reply;
}

/** Recorded op round-trip that must fail with an exact structured error code. */
export async function errCodeOp(
  conn: WireConn,
  method: string,
  code: string,
  params: Record<string, unknown> = {},
  options: CallOpOptions = {},
): Promise<OpReply> {
  const reply = await op(conn, method, params, options);
  expect(reply.ok, reply.raw).toBe(false);
  expect(reply.code, reply.raw).toBe(code);
  return reply;
}

/** The aria snapshot text carried by a snapshot-bearing op result. */
export function snapshotText(reply: OpReply): string {
  return String(reply.result?.snapshot ?? "");
}
