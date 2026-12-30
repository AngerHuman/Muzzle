/**
 * Exclave egress-identity worker (0.9.18): resolves the exclave's own egress
 * region (BCP-47 locale + IANA timezone) in the background so every
 * browser.open can carry a per-session identity that matches the region the
 * exclave actually dials from — instead of Camoucat's hardcoded en-US/UTC
 * defaults at geoip: false.
 *
 * This module lives INSIDE clients/basic/src/egress on purpose: the tree is
 * deployed self-contained (the browser-e2e image copies only this directory,
 * see e2e/browser/Dockerfile), so nothing here may import from outside it —
 * enforced by scripts/check-boundaries.test.ts ("egress tree is
 * self-contained"). Every dependency (the policy dialer, the logger, the
 * endpoint list, the clock) is constructor-injected.
 *
 * Probe path (every outbound byte passes the egress gate):
 *   dialTarget policy dialer (allowedPorts [443], per-attempt dial timeout
 *   override) -> raw TCP socket to a validated public IP -> tls.connect
 *   ({ socket, servername: host, rejectUnauthorized: true }) — SNI + WebPKI
 *   hostname verification -> bounded HTTP/1.1 GET via
 *   http.request({ createConnection }) (the artifact-fetch.ts pattern):
 *   no redirect following, content-type must be JSON, hard body cap.
 *   The geo-JSON answer is parsed through the shared @muzzle/protocol
 *   EgressGeoJsonDto — untrusted third-party input, never typeof checks.
 *
 * Privacy: the raw public IP is NEVER logged, never returned to callers and
 * never placed in any payload — only the derived locale/timezone leave the
 * process (attached to browser.open op params). The probe itself necessarily
 * discloses the exclave's source IP to the geo endpoint it dials (that is
 * how an IP-geolocation lookup works), which is exactly why the worker is
 * lazy/opt-in (0.10.5 T12b): it dials third-party endpoints only when
 * browser.* actually needs an identity or the operator explicitly opts in
 * via MUZZLE_EGRESS_IDENTITY. Log messages carry state transitions and
 * error classes only.
 *
 * State machine: "resolving" (initial probe in flight, no value yet) /
 * "ready" (a last-known value exists) / "failed" (no value has EVER been
 * resolved). A scheduled refresh failure NEVER downgrades a ready cache —
 * the last-known value keeps being served; only the backoff schedule
 * changes. The network probe runs on every refresh tick (an IP change must
 * be detectable); "IP unchanged" skips only the country->locale re-map.
 *
 * Timing (all timers .unref()'d):
 * - total probe budget 4 s across all endpoint attempts (failover inside
 *   the one absolute deadline; the remaining budget is recomputed before
 *   EVERY stage — dial, TLS handshake, HTTP read — so the stages cannot
 *   compound past the deadline) — strictly below the 5 s browser_open
 *   wait bound;
 * - per-attempt dial timeout ~1.5 s, TLS+read bounded by the remaining
 *   budget;
 * - refresh every 30-60 min (base + jitter); on failure a capped
 *   exponential backoff (first retry after 1 min, doubling per
 *   consecutive failure; base + jitter together capped at 30 min).
 *
 * Lifecycle: start() kicks the initial probe; stop() clears the timer,
 * destroys any in-flight probe socket WITH an explicit error (so the
 * in-flight dial/TLS/HTTP stage promises settle immediately instead of
 * hanging until their stage timers fire) and forbids new probes (stdin EOF,
 * self-update execve). 0.10.5 T12b: the worker is LAZY/OPT-IN — the process
 * wiring (index.ts) starts it only when MUZZLE_EGRESS_IDENTITY opts in
 * (any value but "off"), and a worker constructed with `lazy: true` starts
 * itself on the FIRST waitForIdentity call, i.e. the first browser.* use
 * that needs an identity; "off" never starts it at all. In-memory only: no
 * disk cache, no external config — a process restart is a cold start by
 * design.
 */

import { randomUUID } from "node:crypto";
import http from "node:http";
import net from "node:net";
import tls from "node:tls";
import { EgressGeoJsonDto } from "@muzzle/protocol/browser-dto";
import { IsBlankAsAbsent, IsString, Transform, Trim, Validator } from "@muzzle/validator";

/**
 * A probe failure with a fixed machine-readable KIND. The kind — never the
 * underlying message — is what gets logged: stack/TLS/HTTP error messages
 * and validator issue texts can echo arbitrary peer-controlled content
 * (and dialer errors name IPs), so none of that may reach the log.
 */
class ProbeError extends Error {
  constructor(readonly kind: string) {
    super(`egress-identity probe failed: ${kind}`);
    this.name = "ProbeError";
  }
}

/** The log-safe classification of a probe failure (never echoes content). */
function probeFailureClass(error: unknown): string {
  return error instanceof ProbeError ? error.kind : "unexpected";
}

/** One built-in HTTPS geo-JSON endpoint (host + path; port is always 443). */
export interface GeoEndpoint {
  host: string;
  path: string;
}

/**
 * The built-in endpoint list — fixed at build time, zero external config.
 * Each returns `ip` + `timezone` (IANA) + `country_code` (ISO alpha-2) in one
 * JSON response; extra keys are stripped by the DTO. Order is the failover
 * order inside the shared probe budget.
 */
export const DEFAULT_GEO_ENDPOINTS: readonly GeoEndpoint[] = [
  { host: "ipapi.co", path: "/json/" },
  { host: "get.geojs.io", path: "/v1/ip/geo.json" },
  { host: "api.ip.sb", path: "/geoip" },
];

/**
 * Curated built-in country_code -> primary BCP-47 locale table. Deliberately
 * approximate for multilingual countries (CH/BE/CA/IN/ZA have no single
 * "correct" locale) — the table picks the most common primary. A country
 * absent from the table yields NO locale (the timezone still applies); the
 * worker never guesses and never falls back to the host LANG/TZ.
 */
export const COUNTRY_TO_LOCALE: Readonly<Record<string, string>> = {
  AR: "es-AR",
  AT: "de-AT",
  AU: "en-AU",
  BE: "nl-BE",
  BG: "bg-BG",
  BR: "pt-BR",
  BY: "be-BY",
  CA: "en-CA",
  CH: "de-CH",
  CL: "es-CL",
  CN: "zh-CN",
  CO: "es-CO",
  CZ: "cs-CZ",
  DE: "de-DE",
  DK: "da-DK",
  EE: "et-EE",
  EG: "ar-EG",
  ES: "es-ES",
  FI: "fi-FI",
  FR: "fr-FR",
  GB: "en-GB",
  GR: "el-GR",
  HK: "zh-HK",
  HU: "hu-HU",
  ID: "id-ID",
  IE: "en-IE",
  IL: "he-IL",
  IN: "en-IN",
  IS: "is-IS",
  IT: "it-IT",
  JP: "ja-JP",
  KR: "ko-KR",
  LT: "lt-LT",
  LU: "fr-LU",
  LV: "lv-LV",
  MX: "es-MX",
  MY: "ms-MY",
  NL: "nl-NL",
  NO: "nb-NO",
  NZ: "en-NZ",
  PE: "es-PE",
  PH: "en-PH",
  PL: "pl-PL",
  PT: "pt-PT",
  RO: "ro-RO",
  RU: "ru-RU",
  SA: "ar-SA",
  SE: "sv-SE",
  SG: "en-SG",
  SK: "sk-SK",
  TH: "th-TH",
  TR: "tr-TR",
  TW: "zh-TW",
  UA: "uk-UA",
  US: "en-US",
  VE: "es-VE",
  VN: "vi-VN",
  ZA: "en-ZA",
};

/**
 * 0.10.5 T12b: how the process wiring may start the egress-identity worker.
 * - "lazy" (default, env absent/blank): no probe at startup — the worker
 *   starts itself on the FIRST browser.* use that waits for an identity.
 * - "eager" (env set to any value but "off"): explicit operator opt-in —
 *   start() runs at startup, as 0.9.18 always did.
 * - "off": never start, never probe — browser.open falls back to the
 *   Camoucat defaults with the structured egressIdentityWarning.
 */
export type EgressIdentityMode = "lazy" | "eager" | "off";

/** The opt-in/opt-out knob for the egress-identity worker. */
export const EGRESS_IDENTITY_ENV = "MUZZLE_EGRESS_IDENTITY";

class EgressIdentityEnvDto extends Validator {
  // TC39 decorators apply bottom-up: @IsString (bottom) runs first, then
  // @Trim, then @IsBlankAsAbsent, then the lowercase @Transform, so the
  // mode mapping below compares a normalized value ("OFF" opts out like
  // "off").
  @Transform((value: unknown) => (typeof value === "string" ? value.toLowerCase() : value))
  @IsBlankAsAbsent()
  @Trim()
  @IsString()
  value?: string;
}

/**
 * The worker start mode from the process env (AGENTS.md: env parsing goes
 * through a @muzzle/validator DTO, never handwritten checks). An absent or
 * blank knob is the lazy default; "off" (any case) is the hard opt-out;
 * every other explicit value is the operator opting in to an eager start.
 */
export function egressIdentityModeFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): EgressIdentityMode {
  const parsed = EgressIdentityEnvDto.validate({ value: env[EGRESS_IDENTITY_ENV] });
  const raw = parsed.ok ? parsed.value.value : undefined;
  if (raw === undefined) return "lazy";
  if (raw === "off") return "off";
  return "eager";
}

/** The resolved egress identity attached to browser.open op params. */
export interface EgressIdentityValue {
  locale?: string;
  timezone?: string;
}

/**
 * The provider contract TcpApi.browserOpen relies on (the worker satisfies
 * it structurally). Defined inside the egress tree so the tree stays
 * self-contained; consumers outside the tree import the type from here.
 */
export interface EgressIdentityProvider {
  /**
   * The last-known resolved identity, or null when none has ever been
   * resolved. Synchronous, zero I/O — the open path never blocks on it.
   */
  currentIdentity(): EgressIdentityValue | null;
  /**
   * Hybrid wait used by browser_open when no ready value exists: resolves
   * immediately with the ready value, awaits the ONE in-flight probe
   * (single-flight — concurrent callers share it) bounded by the per-caller
   * timeout, or resolves null when no probe is in flight (failed/backoff).
   * Starts a probe only for a lazy worker (0.10.5 T12b) on its FIRST wait —
   * the browser.* usage trigger; otherwise never starts a new probe.
   * `signal` aborts the WAIT only (rejects) — the shared probe itself is
   * never cancelled by a caller.
   */
  waitForIdentity(timeoutMs: number, signal?: AbortSignal): Promise<EgressIdentityValue | null>;
}

export interface EgressIdentityWorkerOptions {
  /**
   * The policy-gated dial: (host, port, dialTimeoutMs) => connected socket.
   * Production wires dialTarget with { allowedPorts: [443] } and the
   * per-attempt timeout override; tests inject a loopback fake.
   */
  dial: (host: string, port: number, dialTimeoutMs: number) => Promise<net.Socket>;
  /** Structured log sink; state transitions and error classes only, never IPs. */
  log?: (message: string) => void;
  /** Endpoint list override (tests); default: DEFAULT_GEO_ENDPOINTS. */
  endpoints?: readonly GeoEndpoint[];
  /**
   * Test-only: extra TLS trust anchors (a loopback CA/cert) for the probe's
   * tls.connect. Production leaves it undefined (system WebPKI only).
   */
  tlsCa?: string | string[];
  /** Clock override (tests). */
  now?: () => number;
  /** Jitter source override (tests), returns [0, 1). */
  random?: () => number;
  /** Refresh base interval ms (default 30 min). */
  refreshBaseMs?: number;
  /** Refresh jitter range ms (default 30 min -> 30-60 min overall). */
  refreshJitterMs?: number;
  /** Backoff base ms after a failed probe (default 1 min; first retry). */
  backoffBaseMs?: number;
  /** Backoff cap ms bounding base + jitter together (default 30 min). */
  backoffCapMs?: number;
  /** Total probe budget across ALL endpoint attempts (default 4 s). */
  probeBudgetMs?: number;
  /** Per-attempt dial timeout override (default 1.5 s). */
  dialTimeoutMs?: number;
  /** Hard response body cap in bytes (default 64 KiB). */
  bodyCapBytes?: number;
  /**
   * 0.10.5 T12b lazy opt-in: when true, the worker NEVER probes on its own
   * at startup — the first waitForIdentity() call (the browser.* open path)
   * starts the initial probe, and afterwards the refresh/backoff schedule
   * owns probing. Default false (start() must be called explicitly).
   */
  lazy?: boolean;
}

/** Total probe budget: strictly below the 5 s browser_open wait bound. */
export const PROBE_BUDGET_MS = 4_000;
/** Per-attempt dial timeout override for the policy dialer. */
export const PROBE_DIAL_TIMEOUT_MS = 1_500;
/** Hard geo-JSON response body cap (64 KiB — far above any real answer). */
export const PROBE_BODY_CAP_BYTES = 64 * 1024;
/** Refresh base interval (30 min) + jitter (up to 30 min) = 30-60 min. */
export const REFRESH_BASE_MS = 30 * 60_000;
export const REFRESH_JITTER_MS = 30 * 60_000;
/** Failure backoff: first retry after 1 min, doubling; base + jitter capped at 30 min. */
export const BACKOFF_BASE_MS = 60_000;
export const BACKOFF_CAP_MS = 30 * 60_000;

type WorkerState = "resolving" | "ready" | "failed";

interface ResolvedIdentity {
  ip: string;
  locale?: string;
  timezone: string;
}

/**
 * Normalize an IP literal for the unchanged-IP comparison: IPv4-mapped IPv6
 * ("::ffff:192.0.2.1") collapses to the dotted quad so a dual-stack probe
 * that alternates address families does not look like an egress change.
 * Domain logic on the wire value, not a DTO shape (AGENTS.md exception).
 */
export function normalizeIp(ip: string): string {
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(ip);
  return mapped !== null ? (mapped[1] as string) : ip;
}

/** Map a geo country_code to the curated primary locale (undefined when unmapped). */
export function localeForCountry(countryCode: string): string | undefined {
  return COUNTRY_TO_LOCALE[countryCode.toUpperCase()];
}

export class EgressIdentityWorker implements EgressIdentityProvider {
  private readonly dial: (host: string, port: number, dialTimeoutMs: number) => Promise<net.Socket>;
  private readonly log: (message: string) => void;
  private readonly endpoints: readonly GeoEndpoint[];
  private readonly tlsCa: string | string[] | undefined;
  private readonly now: () => number;
  private readonly random: () => number;
  private readonly refreshBaseMs: number;
  private readonly refreshJitterMs: number;
  private readonly backoffBaseMs: number;
  private readonly backoffCapMs: number;
  private readonly probeBudgetMs: number;
  private readonly dialTimeoutMs: number;
  private readonly bodyCapBytes: number;
  private readonly lazy: boolean;

  private state: WorkerState = "resolving";
  private lastKnown: ResolvedIdentity | null = null;
  /** Whether start() has ever run (the lazy first-use trigger fires once). */
  private started = false;
  /** The ONE in-flight probe promise (single-flight for all waiters). */
  private inFlight: Promise<void> | null = null;
  private refreshTimer: ReturnType<typeof setTimeout> | null = null;
  private consecutiveFailures = 0;
  private stopped = false;
  /** Live probe sockets, destroyed on stop() (abort the in-flight probe). */
  private readonly activeSockets = new Set<net.Socket>();

  constructor(opts: EgressIdentityWorkerOptions) {
    this.dial = opts.dial;
    this.log = opts.log ?? (() => {});
    this.endpoints = opts.endpoints ?? DEFAULT_GEO_ENDPOINTS;
    this.tlsCa = opts.tlsCa;
    this.now = opts.now ?? (() => Date.now());
    this.random = opts.random ?? (() => Math.random());
    this.refreshBaseMs = opts.refreshBaseMs ?? REFRESH_BASE_MS;
    this.refreshJitterMs = opts.refreshJitterMs ?? REFRESH_JITTER_MS;
    this.backoffBaseMs = opts.backoffBaseMs ?? BACKOFF_BASE_MS;
    this.backoffCapMs = opts.backoffCapMs ?? BACKOFF_CAP_MS;
    this.probeBudgetMs = opts.probeBudgetMs ?? PROBE_BUDGET_MS;
    this.dialTimeoutMs = opts.dialTimeoutMs ?? PROBE_DIAL_TIMEOUT_MS;
    this.bodyCapBytes = opts.bodyCapBytes ?? PROBE_BODY_CAP_BYTES;
    this.lazy = opts.lazy ?? false;
  }

  /** Kick the initial probe and arm the refresh schedule. Idempotent. */
  start(): void {
    if (this.stopped) return;
    this.started = true;
    if (this.inFlight !== null) return;
    this.log("egress-identity: starting initial probe");
    this.launchProbe();
  }

  /**
   * Stop the worker: clear the refresh timer, destroy any in-flight probe
   * socket WITH an explicit error (the in-flight dial/TLS/HTTP stage
   * promises settle on the resulting error/close events immediately
   * instead of hanging until their stage timers fire) and forbid new
   * probes. Idempotent. Called on stdin EOF and before the self-update
   * execve.
   */
  stop(reason = "stopped"): void {
    if (this.stopped) return;
    this.stopped = true;
    if (this.refreshTimer !== null) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = null;
    }
    for (const sock of this.activeSockets) {
      try {
        sock.destroy(new Error("egress-identity worker stopped"));
      } catch {
        // Best-effort: the socket is already broken.
      }
    }
    this.activeSockets.clear();
    this.log(`egress-identity: stopped (${reason})`);
  }

  get isStopped(): boolean {
    return this.stopped;
  }

  /** Current state name (tests/diagnostics; never carries the raw IP). */
  get currentState(): WorkerState {
    return this.state;
  }

  currentIdentity(): EgressIdentityValue | null {
    const known = this.lastKnown;
    if (known === null) return null;
    return {
      ...(known.locale !== undefined ? { locale: known.locale } : {}),
      timezone: known.timezone,
    };
  }

  waitForIdentity(timeoutMs: number, signal?: AbortSignal): Promise<EgressIdentityValue | null> {
    const known = this.lastKnown;
    if (known !== null) {
      return Promise.resolve({
        ...(known.locale !== undefined ? { locale: known.locale } : {}),
        timezone: known.timezone,
      });
    }
    // 0.10.5 T12b lazy opt-in: the FIRST browser.* use that waits for an
    // identity starts the probe (once — afterwards the refresh/backoff
    // schedule owns probing, so a failed probe is never retried by opens).
    if (this.lazy && !this.started && !this.stopped) this.start();
    const inFlight = this.inFlight;
    // No ready value and no probe running (failed/backoff, or a non-lazy
    // worker that was never started): answer the fallback immediately.
    if (inFlight === null || this.stopped) return Promise.resolve(null);
    return new Promise<EgressIdentityValue | null>((resolve, reject) => {
      let settled = false;
      const finish = (value: EgressIdentityValue | null): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        resolve(value);
      };
      const onAbort = (): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        // The WAIT is cancelled; the shared probe keeps running and warms
        // the cache for the next open.
        reject(new Error("muzzle: browser_open cancelled while awaiting egress identity"));
      };
      const timer = setTimeout(() => finish(null), timeoutMs);
      timer.unref?.();
      if (signal?.aborted === true) {
        onAbort();
        return;
      }
      signal?.addEventListener("abort", onAbort);
      // Every concurrent caller awaits THIS one promise; a late completion
      // still updates lastKnown inside the probe, warming the next open.
      void inFlight.then(
        () => finish(this.currentIdentity()),
        () => finish(null),
      );
    });
  }

  // -------------------------------------------------------------------------
  // Probe scheduling
  // -------------------------------------------------------------------------

  private launchProbe(): void {
    if (this.stopped || this.inFlight !== null) return;
    const probe = this.runProbe();
    this.inFlight = probe;
    void probe.then(
      () => {
        if (this.inFlight === probe) this.inFlight = null;
      },
      () => {
        if (this.inFlight === probe) this.inFlight = null;
      },
    );
  }

  private scheduleNext(delayMs: number): void {
    if (this.stopped || this.refreshTimer !== null) return;
    this.refreshTimer = setTimeout(() => {
      this.refreshTimer = null;
      if (this.stopped) return;
      this.launchProbe();
    }, delayMs);
    this.refreshTimer.unref?.();
  }

  private refreshDelayMs(): number {
    return this.refreshBaseMs + Math.floor(this.random() * this.refreshJitterMs);
  }

  private backoffDelayMs(): number {
    // First failure retries after backoffBaseMs (2^0), doubling per
    // consecutive failure; the cap bounds base + jitter TOGETHER so the
    // schedule can never exceed backoffCapMs.
    const exponent = Math.max(0, this.consecutiveFailures - 1);
    const base = Math.min(this.backoffBaseMs * 2 ** exponent, this.backoffCapMs);
    const jitter = Math.floor(this.random() * this.backoffBaseMs);
    return Math.min(base + jitter, this.backoffCapMs);
  }

  // -------------------------------------------------------------------------
  // The probe itself
  // -------------------------------------------------------------------------

  private async runProbe(): Promise<void> {
    // ONE absolute deadline for the whole probe (all endpoints, all
    // stages). probeEndpoint recomputes the remaining budget before every
    // stage, so dial + TLS + HTTP cannot compound past it.
    const deadline = this.now() + this.probeBudgetMs;
    for (const endpoint of this.endpoints) {
      if (this.stopped) return;
      if (deadline - this.now() <= 0) break;
      try {
        const geo = await this.probeEndpoint(endpoint, deadline);
        if (this.stopped) return;
        this.applyResolution(geo);
        this.consecutiveFailures = 0;
        this.scheduleNext(this.refreshDelayMs());
        return;
      } catch (error) {
        if (this.stopped) return;
        // Failover to the next endpoint inside the same deadline. Log the
        // failure CLASS only — never the IP, never response content, never
        // stack error text (which can echo peer-controlled data).
        this.log(
          `egress-identity: probe attempt failed (${endpoint.host}): ${probeFailureClass(error)}`,
        );
      }
    }
    if (this.stopped) return;
    this.noteProbeFailure();
  }

  private noteProbeFailure(): void {
    this.consecutiveFailures += 1;
    if (this.lastKnown === null) {
      // No value has ever been resolved: the state is "failed" until the
      // first success. A ready cache is NEVER downgraded by a refresh
      // failure — the last-known value keeps being served.
      this.state = "failed";
    }
    this.log(
      `egress-identity: probe failed (consecutive=${this.consecutiveFailures}, state=${this.state})`,
    );
    this.scheduleNext(this.backoffDelayMs());
  }

  private applyResolution(geo: { ip: string; timezone: string; countryCode: string }): void {
    const ip = normalizeIp(geo.ip);
    const previous = this.lastKnown;
    if (previous !== null && previous.ip === ip) {
      // IP unchanged: the network probe still ran (an egress change must be
      // detectable), but the identity re-map is skipped — the last-known
      // locale/timezone stand.
      this.state = "ready";
      this.log("egress-identity: probe ok, egress IP unchanged (identity kept)");
      return;
    }
    const locale = localeForCountry(geo.countryCode);
    this.lastKnown = {
      ip,
      ...(locale !== undefined ? { locale } : {}),
      timezone: geo.timezone,
    };
    this.state = "ready";
    // Locale/timezone are coarse, non-secret values; the raw IP is never
    // logged. Guard the derived locale with the shared shape helpers as a
    // defense-in-depth trip over the built-in table.
    this.log(
      `egress-identity: resolved (locale=${locale ?? "unmapped"}, timezone=${geo.timezone})`,
    );
  }

  /**
   * One endpoint attempt inside the shared absolute DEADLINE. The remaining
   * budget is recomputed before EVERY stage (dial, TLS handshake, HTTP
   * read) — a slow stage can never hand its stale budget to the next one,
   * so the stages cannot compound past the deadline. Any stage that finds
   * the budget exhausted fails immediately.
   */
  private async probeEndpoint(
    endpoint: GeoEndpoint,
    deadline: number,
  ): Promise<{ ip: string; timezone: string; countryCode: string }> {
    let remaining = deadline - this.now();
    if (remaining <= 0) throw new ProbeError("budget_exhausted");
    const dialBudget = Math.max(1, Math.min(this.dialTimeoutMs, remaining));
    let sock: net.Socket;
    try {
      sock = await this.dial(endpoint.host, 443, dialBudget);
    } catch {
      // The dialer's own error text names IPs — never propagate it.
      throw new ProbeError("dial_failed");
    }
    // A stop() that landed while the dial was in flight must abort the
    // probe here — the socket is not yet registered for the stop() sweep.
    if (this.stopped) {
      try {
        sock.destroy(new Error("egress-identity worker stopped"));
      } catch {
        // Best-effort.
      }
      throw new ProbeError("stopped");
    }
    this.activeSockets.add(sock);
    try {
      remaining = deadline - this.now();
      if (remaining <= 0) throw new ProbeError("budget_exhausted");
      const secure = await this.connectTls(sock, endpoint.host, remaining);
      if (this.stopped) {
        try {
          secure.destroy(new Error("egress-identity worker stopped"));
        } catch {
          // Best-effort.
        }
        throw new ProbeError("stopped");
      }
      remaining = deadline - this.now();
      if (remaining <= 0) throw new ProbeError("budget_exhausted");
      const body = await this.httpGetJson(secure, endpoint, remaining);
      let raw: unknown;
      try {
        raw = JSON.parse(body.toString("utf8"));
      } catch {
        throw new ProbeError("bad_json");
      }
      const parsed = EgressGeoJsonDto.validate(raw);
      if (!parsed.ok) {
        // The validator's issue text can echo raw input — classify only.
        throw new ProbeError("dto_invalid");
      }
      return {
        ip: parsed.value.ip,
        timezone: parsed.value.timezone,
        countryCode: parsed.value.country_code,
      };
    } finally {
      this.activeSockets.delete(sock);
      try {
        sock.destroy();
      } catch {
        // Best-effort: the socket is already broken.
      }
    }
  }

  /**
   * TLS over the policy-dialed raw socket: SNI + WebPKI hostname
   * verification (rejectUnauthorized stays true; the endpoint HOSTNAME is
   * verified, never the dialed IP). Bounded by the remaining budget, and
   * settles on socket close/error as well — a stop() that destroys the
   * underlying socket aborts the handshake immediately instead of hanging
   * until the stage timer fires.
   */
  private connectTls(sock: net.Socket, host: string, budgetMs: number): Promise<tls.TLSSocket> {
    return new Promise((resolve, reject) => {
      let settled = false;
      const fail = (error: ProbeError): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(error);
      };
      const timer = setTimeout(
        () => {
          try {
            sock.destroy(new Error("egress-identity TLS handshake timed out"));
          } catch {
            // Best-effort.
          }
          fail(new ProbeError("tls_timeout"));
        },
        Math.max(1, budgetMs),
      );
      timer.unref?.();
      const secure = tls.connect({
        socket: sock,
        servername: host,
        rejectUnauthorized: true,
        ...(this.tlsCa !== undefined ? { ca: this.tlsCa } : {}),
      });
      secure.once("secureConnect", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(secure);
      });
      secure.once("error", () => fail(new ProbeError("tls_failed")));
      // The underlying socket being destroyed (stop(), peer reset) surfaces
      // as close — settle immediately rather than waiting out the timer.
      secure.once("close", () => fail(new ProbeError("tls_closed")));
    });
  }

  /**
   * Bounded HTTP/1.1 GET over the TLS socket (the artifact-fetch.ts
   * createConnection pattern): NO redirect following (any non-200 fails the
   * attempt), content-type must be JSON, hard body cap. Bounded by the
   * remaining budget, and settles on request/response close, abort and
   * error events as well — a stop() that destroys the underlying socket
   * aborts the read immediately instead of hanging until the stage timer
   * fires.
   */
  private httpGetJson(
    secure: tls.TLSSocket,
    endpoint: GeoEndpoint,
    budgetMs: number,
  ): Promise<Buffer> {
    return new Promise((resolve, reject) => {
      let settled = false;
      const fail = (error: ProbeError): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        try {
          secure.destroy();
        } catch {
          // Best-effort.
        }
        reject(error);
      };
      // Bun note (same as artifact-fetch): createConnection is honored only
      // with NO agent option; the unique fake host keeps the global agent
      // key unique and the real endpoint authority rides in the Host header.
      const req = http.request({
        method: "GET",
        path: endpoint.path,
        host: `geo-probe-${randomUUID()}`,
        port: 1,
        headers: {
          Host: endpoint.host,
          Accept: "application/json",
          "User-Agent": "muzzle-egress-identity",
          Connection: "close",
        },
        createConnection: () => secure,
      });
      const timer = setTimeout(() => fail(new ProbeError("http_timeout")), Math.max(1, budgetMs));
      timer.unref?.();
      req.on("response", (res) => {
        const status = res.statusCode ?? 0;
        // No redirect following: a 3xx (or any non-200) fails the attempt and
        // the failover moves to the next endpoint.
        if (status !== 200) {
          res.resume();
          fail(new ProbeError("http_status"));
          return;
        }
        const contentType = res.headers["content-type"];
        if (typeof contentType !== "string" || !contentType.toLowerCase().includes("json")) {
          res.resume();
          fail(new ProbeError("bad_content_type"));
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          if (settled) return;
          total += chunk.length;
          if (total > this.bodyCapBytes) {
            fail(new ProbeError("body_cap"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(Buffer.concat(chunks));
        });
        // A response that closes or aborts without ending (peer reset,
        // stop() destroying the socket) fails the attempt immediately.
        res.on("aborted", () => fail(new ProbeError("http_aborted")));
        res.on("close", () => fail(new ProbeError("http_closed")));
        res.on("error", () => fail(new ProbeError("http_failed")));
      });
      req.on("error", () => fail(new ProbeError("http_failed")));
      req.on("close", () => fail(new ProbeError("http_closed")));
      req.end();
    });
  }
}
