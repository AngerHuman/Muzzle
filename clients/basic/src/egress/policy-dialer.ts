/**
 * Exclave egress policy dialer: the SSRF/DNS-rebinding gate every OPEN
 * passes through before any byte reaches a target.
 *
 * Enforcement (defense in depth — the Hub ops layer and the navigator
 * loopback proxy check the same allowlist independently):
 * - allowlist membership (exact or "*.example.com") and port membership;
 * - resolve ALL A/AAA answers fresh at dial time — STRICT all-address rule:
 *   ONE non-public/special answer (rebinding, split-horizon DNS, mixed
 *   answers) denies the whole dial, unlike the retired connector which
 *   accepted the first public answer;
 * - dial ONLY the validated IPs, never the hostname (rebinding-safe), trying
 *   each validated address in order until one connects (R3: a dual-stack
 *   host whose first answer is unreachable falls back to the next validated
 *   address instead of failing);
 * - IP literals are validated directly, no DNS involved.
 *
 * `allowPrivateTargets` is an explicit TEST-ONLY knob (the e2e harness sets
 * it because login.poc.test resolves to a private compose address). It
 * defaults to false and production never sets it.
 */
import dns from "node:dns";
import net from "node:net";
import { hostAllowed, isPublicIp } from "@muzzle/protocol/egress-policy";

export type PolicyErrorCode =
  | "not_allowed"
  | "bad_port"
  | "resolve_failed"
  | "dns_denied"
  | "dial_failed";

export class PolicyError extends Error {
  constructor(
    readonly code: PolicyErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "PolicyError";
  }
}

export interface PolicyDialerOptions {
  /** Domain allowlist (exact or "*.example.com"). Empty denies everything. */
  allowlist: string[];
  /** Allowed destination ports. Production: [443] only. */
  allowedPorts: number[];
  /** Test-only: skip the public-IP rule entirely. Default false. */
  allowPrivateTargets?: boolean;
  /** Per-dial connect timeout ms (bounds a blackholed address). */
  dialTimeoutMs?: number;
  /**
   * Injected resolver returning ALL A/AAAA answers for a host. Defaults to
   * dns.promises.lookup(all: true). Tests inject a table-driven fake.
   */
  resolveAll?: (host: string) => Promise<string[]>;
}

async function defaultResolveAll(host: string): Promise<string[]> {
  const answers = await dns.promises.lookup(host, { all: true });
  return answers.map((a) => a.address);
}

/**
 * Check-only policy gate (allowlist + port). Throws PolicyError on denial.
 */
export function checkHostPort(opts: PolicyDialerOptions, host: string, port: number): void {
  if (!hostAllowed(opts.allowlist, host)) {
    throw new PolicyError("not_allowed", `host ${host} is not in the allowlist`);
  }
  if (!opts.allowedPorts.includes(port)) {
    throw new PolicyError("bad_port", `port ${port} is not allowed`);
  }
}

/**
 * Full gate + dial: re-check allowlist/port, resolve ALL A/AAAA answers
 * fresh, deny when any answer is non-public/special (DNS rebinding / SSRF),
 * then dial only the validated IPs. Returns the connected socket.
 *
 * R5: ONE shared deadline across all candidate IPs — the per-IP timeout no
 * longer compounds (N answers can no longer multiply the dial budget).
 */
export async function dialTarget(
  opts: PolicyDialerOptions,
  host: string,
  port: number,
): Promise<net.Socket> {
  checkHostPort(opts, host, port);
  const allowPrivate = opts.allowPrivateTargets === true;
  const deadline = Date.now() + (opts.dialTimeoutMs ?? 10_000);

  // IP literal: validate directly, no DNS involved.
  if (net.isIP(host) !== 0) {
    if (!allowPrivate && !isPublicIp(host)) {
      throw new PolicyError("dns_denied", `host ${host} is not a public IP`);
    }
    return dialIp(host, port, deadline);
  }

  const resolveAll = opts.resolveAll ?? defaultResolveAll;
  let answers: string[];
  try {
    answers = await resolveAll(host);
  } catch {
    throw new PolicyError("resolve_failed", `cannot resolve ${host}`);
  }
  if (answers.length === 0) {
    throw new PolicyError("resolve_failed", `no addresses for ${host}`);
  }
  if (!allowPrivate) {
    // STRICT rule: every answer must be public. One private/special answer
    // (rebinding, split-horizon DNS) denies the whole dial.
    for (const address of answers) {
      if (!isPublicIp(address)) {
        throw new PolicyError(
          "dns_denied",
          `host ${host} resolved to non-public address ${address}`,
        );
      }
    }
  }
  // R3: dial only validated IPs, never the hostname (rebinding-safe). Try
  // each validated address in order — a dual-stack host whose first answer
  // (e.g. an unreachable IPv6) fails over to the next validated address
  // instead of denying the whole dial. Every answer was validated above, so
  // the fallback cannot widen the target set. R5: all attempts share the
  // one deadline computed above.
  let lastError: PolicyError | null = null;
  for (const address of answers) {
    if (deadline - Date.now() <= 0) {
      throw new PolicyError("dial_failed", `dial ${host}:${port} exceeded the shared deadline`);
    }
    try {
      return await dialIp(address, port, deadline);
    } catch (err) {
      lastError =
        err instanceof PolicyError
          ? err
          : new PolicyError("dial_failed", `dial ${address}:${port} failed`);
    }
  }
  throw lastError ?? new PolicyError("dial_failed", `dial ${host}:${port} failed`);
}

function dialIp(ip: string, port: number, deadline: number): Promise<net.Socket> {
  const remaining = Math.max(1, deadline - Date.now());
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: ip, port, allowHalfOpen: true });
    const timer = setTimeout(() => {
      sock.destroy();
      reject(new PolicyError("dial_failed", `dial ${ip}:${port} timed out`));
    }, remaining);
    sock.once("connect", () => {
      clearTimeout(timer);
      resolve(sock);
    });
    sock.once("error", (err) => {
      clearTimeout(timer);
      reject(new PolicyError("dial_failed", `dial ${ip}:${port} failed: ${err.message}`));
    });
  });
}
