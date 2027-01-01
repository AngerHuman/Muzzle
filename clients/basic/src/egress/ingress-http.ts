/**
 * Shared grant-authenticated HTTP bootstrap for the direct :9444 ingress
 * (CR16-03): the real ingress authority in the Host header, the Bearer
 * grant token with its four binding headers, and the Bun workaround — a
 * unique fake host plus `createConnection` over the already-dialed
 * pinned-TLS socket, with NO agent option (`createConnection` is honored
 * only then; the unique fake host keeps the global agent key unique).
 *
 * One owner so the phase-1 READY upgrade and the media artifact GET cannot
 * drift apart. Like the rest of the egress tree this module is
 * self-contained (no `../` imports — scripts/check-boundaries.test.ts).
 *
 * Deliberately NOT shared here: the deadline values and the abort/error
 * mapping. The phase-1 upgrade has a fixed deadline and no caller signal;
 * the media fetch has a configurable deadline and maps a caller abort to a
 * structured "aborted" failure — those stay at the call sites.
 */
import { randomUUID } from "node:crypto";
import http from "node:http";
import type tls from "node:tls";
import {
  EGRESS_HEADER_EXCLAVE_ID,
  EGRESS_HEADER_GRANT_EXPIRES_AT,
  EGRESS_HEADER_HUB_BOOT_ID,
  EGRESS_HEADER_SESSION_ID,
  type EgressGrant,
  formatConnectAuthority,
} from "@muzzle/protocol/egress-policy";

/**
 * The grant-authenticated headers every direct-ingress request carries: the
 * real ingress authority in Host (the fake host is only the Bun agent key)
 * and the bearer grant with its session/exclave/boot-id/expiry binding.
 */
export function grantAuthHeaders(grant: EgressGrant): Record<string, string> {
  return {
    Host: formatConnectAuthority(grant.ingressHost, grant.ingressPort),
    Authorization: `Bearer ${grant.token}`,
    [EGRESS_HEADER_SESSION_ID]: grant.sessionId,
    [EGRESS_HEADER_EXCLAVE_ID]: grant.exclaveId,
    [EGRESS_HEADER_HUB_BOOT_ID]: grant.hubBootId,
    [EGRESS_HEADER_GRANT_EXPIRES_AT]: String(grant.grantExpiresAt),
  };
}

export interface IngressRequestOptions {
  method: string;
  path: string;
  grant: EgressGrant;
  /** The already-dialed pinned-TLS socket the request rides. */
  sock: tls.TLSSocket;
  /** Fake-host prefix; a unique suffix is appended (the Bun agent key). */
  hostPrefix: string;
  /** Operation-specific headers (Upgrade, Range, Connection, ...). */
  headers?: Record<string, string>;
}

/**
 * One HTTP request over an already-dialed pinned-TLS ingress socket, with
 * the shared grant-authenticated bootstrap. Bun note: `createConnection` is
 * honored only with NO agent option; the unique fake host keeps the global
 * agent key unique and the real ingress authority rides in the explicit
 * Host header.
 */
export function ingressRequest(opts: IngressRequestOptions): http.ClientRequest {
  return http.request({
    method: opts.method,
    path: opts.path,
    host: `${opts.hostPrefix}-${randomUUID()}`,
    port: 1,
    headers: { ...grantAuthHeaders(opts.grant), ...opts.headers },
    createConnection: () => opts.sock,
  });
}

/**
 * Arms the whole-request deadline on an ingress request: the timer destroys
 * the request with the operation's timeout message and is unref'd so it
 * never keeps the process alive. Returns the clear function that every
 * settle path must call.
 */
export function armIngressDeadline(
  req: http.ClientRequest,
  timeoutMs: number,
  timeoutMessage: string,
): () => void {
  const timer = setTimeout(() => {
    req.destroy(new Error(timeoutMessage));
  }, timeoutMs);
  timer.unref?.();
  return () => clearTimeout(timer);
}
