/**
 * `muzzle-execd status` — the read-only half of the ops CLI.
 *
 * It answers "is this host actually serving the gate?" without touching the
 * daemon: it validates the two root-owned inputs through the same loaders the
 * daemon uses at startup (`loadHostState`, `loadGrantKeys`), reads the socket
 * file's mode/owner, asks systemd whether the unit is active, and — the one
 * check root cannot fake — becomes each allowed uid for a single `probe`
 * connection (see `probe.ts`).
 *
 * It opens no Hub session, no exclave session and no secret: nothing here
 * imports a client, and nothing here writes a byte.
 *
 * Exit code: `0` when the inputs, the unit and the socket are usable, `1` when
 * anything in that chain is broken (including "an allowed uid cannot reach the
 * socket"), `2` from the caller for a usage error. Privileged-uids and
 * stale-account findings are loud warnings, not failures: they describe a host
 * that works while being riskier than it should be, which is exactly the case
 * an operator must see but not be blocked by.
 */

import { existsSync, lstatSync, readFileSync } from "node:fs";
import { isExecdProbeResult } from "@muzzle/protocol/execd";
import type { HostState } from "@muzzle/protocol/host-state";
import { type GrantKeySet, loadGrantKeys, loadHostState } from "./config";
import { inspectAllowedUids, parseGroup, parsePasswd } from "./host-inspect";
import { EXECD_PATHS, type ExecdPaths, RUNUSER_CANDIDATES, SUDO_CANDIDATES } from "./paths";
import type { ProbeOutcome } from "./probe";
import { EXECD_VERSION } from "./version";

/** One command result; never throws (the caller decides what a failure means). */
export interface ExecResult {
  status: number;
  stdout: string;
  stderr: string;
}

/** The command seam: `Bun.spawnSync` without a shell, always. */
export type ExecFn = (argv: string[]) => ExecResult;

/** The `stat`/`lstat` subset `status` needs (tests hand in a fake). */
export interface StatLike {
  isSocket(): boolean;
  isFile(): boolean;
  uid: number;
  gid: number;
  mode: number;
}

export interface StatusDeps {
  paths?: Partial<ExecdPaths>;
  exec?: ExecFn;
  readFile?: (path: string) => string;
  listDir?: (path: string) => string[];
  exists?: (path: string) => boolean;
  lstat?: (path: string) => StatLike;
  /**
   * The live reachability check. Defaults to "spawn an allowed uid running this
   * binary with the hidden `--probe` mode"; a test replaces it wholesale.
   */
  probeAsUid?: (uid: number, socketPath: string) => Promise<ProbeOutcome>;
  /** The binary to re-exec for the probe (defaults to the running executable). */
  selfCommand?: () => string[];
  out?: (line: string) => void;
  err?: (line: string) => void;
  getuid?: () => number | null;
  /** `false` only for tests running as a non-root user (see `config.ts`). */
  enforcePermissions?: boolean;
}

/** What `status` learned, kept structured so tests assert data, not text. */
export interface StatusReport {
  /** The execd's own SemVer (embedded at build time), as `--version` prints it. */
  version: string;
  host: { path: string; state: HostState | null; problem: string | null };
  keys: { path: string; kids: string[] | null; problem: string | null };
  socket: {
    path: string;
    present: boolean;
    mode: string | null;
    owner: string | null;
    group: string | null;
    problem: string | null;
  };
  uids: { uid: number; account: string | null; warnings: string[] }[];
  probes: {
    uid: number;
    account: string | null;
    outcome: ProbeOutcome | null;
    problem: string | null;
  }[];
  service: { unit: string; unitPresent: boolean; active: string };
  problems: string[];
  warnings: string[];
}

/**
 * The `PATH` every root command of the executor tooling runs with
 * (`status`, `keys set`, `uninstall`). System directories come FIRST: a
 * binary dropped into `/usr/local/sbin` (or `/usr/local/bin`) must never
 * shadow the system `/usr/sbin` / `/usr/bin` one for a root command, so the
 * `/usr/local` entries come last, after `/sbin:/bin` (T5). Exported so the
 * order is pinned by a test.
 */
export const EXECD_ROOT_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin";

/**
 * The production command runner: no shell, fixed `PATH`, captured output.
 * Exported so `keys-set.ts` and `uninstall.ts` share this one implementation
 * instead of re-declaring it.
 */
export const defaultExec: ExecFn = (argv) => {
  const proc = Bun.spawnSync(argv, {
    stdin: "ignore",
    stdout: "pipe",
    stderr: "pipe",
    env: { PATH: EXECD_ROOT_PATH, LC_ALL: "C" },
  });
  return {
    status: proc.exitCode ?? 1,
    stdout: proc.stdout.toString(),
    stderr: proc.stderr.toString(),
  };
};

/**
 * The argv that re-runs this binary. A compiled `muzzle-execd` re-executes
 * itself; under `bun src/index.ts` the script has to be named explicitly
 * (`process.execPath` is the interpreter there, not the program).
 */
export function selfCommand(
  execPath: string = process.execPath,
  argv: readonly string[] = process.argv,
): string[] {
  const base = execPath.split("/").pop() ?? execPath;
  return base.startsWith("bun") ? [execPath, argv[1] ?? ""] : [execPath];
}

/** `0660`-style rendering of the permission bits. */
function formatMode(mode: number): string {
  return (mode & 0o777).toString(8).padStart(4, "0");
}

function nameOfUid(text: string, uid: number): string | null {
  return parsePasswd(text).find((entry) => entry.uid === uid)?.name ?? null;
}

function nameOfGid(text: string, gid: number): string | null {
  return parseGroup(text).find((row) => row.gid === gid)?.name ?? null;
}

/**
 * The production probe: become `uid` for one connection and run
 * `--probe --socket <path>` on this binary. `sudo -n` never prompts (a status
 * run must not hang on a password), and `runuser` is the fallback on hosts
 * without sudo. Both are `no shell` invocations of a root-owned binary.
 */
function makeProbeAsUid(options: {
  exec: ExecFn;
  exists: (path: string) => boolean;
  selfCommand: () => string[];
  paths: ExecdPaths;
}): (uid: number, socketPath: string) => Promise<ProbeOutcome> {
  return async (uid, socketPath) => {
    const probeArgv = [...options.selfCommand(), "--probe", "--socket", socketPath];

    const sudo = SUDO_CANDIDATES.find((candidate) => options.exists(candidate));
    if (sudo !== undefined) {
      const result = options.exec([sudo, "-n", "-u", `#${uid}`, "--", ...probeArgv]);
      return parseProbeResult(result);
    }

    const runuser = RUNUSER_CANDIDATES.find((candidate) => options.exists(candidate));
    if (runuser === undefined) {
      return {
        ok: false,
        reason:
          "neither sudo nor runuser is installed, so no live probe is possible on this host " +
          "(the socket mode/group above is all that can be checked)",
      };
    }
    const account = nameOfUid(safeRead(options.paths.passwd), uid) ?? String(uid);
    const result = options.exec([runuser, "-u", account, "--", ...probeArgv]);
    return parseProbeResult(result);
  };
}

function safeRead(path: string): string {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return "";
  }
}

/**
 * `--probe` prints one JSON `ProbeOutcome`; anything else is a spawn failure.
 * The shape is re-checked here rather than trusted: the child runs as a
 * different uid, and a truncated or foreign line must read as a failed probe
 * into a reason string, never as a crash in the report.
 */
function parseProbeResult(result: ExecResult): ProbeOutcome {
  const line = result.stdout.trim().split("\n").pop() ?? "";
  try {
    const parsed: unknown = JSON.parse(line);
    if (typeof parsed === "object" && parsed !== null) {
      const record = parsed as Record<string, unknown>;
      if (record.ok === true && isExecdProbeResult(record.result)) {
        return { ok: true, result: record.result };
      }
      if (record.ok === false && typeof record.reason === "string") {
        return { ok: false, reason: record.reason };
      }
    }
  } catch {
    // Fall through to the spawn-failure reading below.
  }
  const detail = result.stderr.trim() || result.stdout.trim() || `exit ${result.status}`;
  return { ok: false, reason: detail };
}

/** Collects everything `status` reports. Never throws. */
export async function collectStatus(
  paths: { hostPath: string; keysPath: string; socketPath: string },
  deps: StatusDeps = {},
): Promise<StatusReport> {
  const execdPaths: ExecdPaths = { ...EXECD_PATHS, ...deps.paths };
  const read = deps.readFile ?? ((path: string) => readFileSync(path, "utf8"));
  const exists = deps.exists ?? ((path: string) => existsSync(path));
  const lstat = deps.lstat ?? ((path: string) => lstatSync(path));
  const exec = deps.exec ?? defaultExec;
  const getuid =
    deps.getuid ?? (() => (typeof process.getuid === "function" ? process.getuid() : null));
  const probeAsUid =
    deps.probeAsUid ??
    makeProbeAsUid({
      exec,
      exists,
      selfCommand: deps.selfCommand ?? (() => selfCommand()),
      paths: execdPaths,
    });

  const loaderOptions = { enforcePermissions: deps.enforcePermissions ?? true };
  const problems: string[] = [];
  const warnings: string[] = [];

  // --- host.json --------------------------------------------------------------------
  let host: HostState | null = null;
  let hostProblem: string | null = null;
  try {
    host = loadHostState(paths.hostPath, loaderOptions);
  } catch (error) {
    hostProblem = error instanceof Error ? error.message : String(error);
    problems.push(`host.json: ${hostProblem}`);
  }

  // --- grant-keys.json --------------------------------------------------------------
  let keys: GrantKeySet | null = null;
  let keysProblem: string | null = null;
  try {
    keys = loadGrantKeys(paths.keysPath, loaderOptions);
  } catch (error) {
    keysProblem = error instanceof Error ? error.message : String(error);
    problems.push(`grant-keys.json: ${keysProblem}`);
  }

  // --- the socket file --------------------------------------------------------------
  const socket: StatusReport["socket"] = {
    path: paths.socketPath,
    present: false,
    mode: null,
    owner: null,
    group: null,
    problem: null,
  };
  const passwdText = safeRead(execdPaths.passwd);
  const groupText = safeRead(execdPaths.group);
  try {
    const stats = lstat(paths.socketPath);
    socket.present = true;
    socket.mode = formatMode(stats.mode);
    socket.owner = nameOfUid(passwdText, stats.uid) ?? String(stats.uid);
    socket.group = nameOfGid(groupText, stats.gid) ?? String(stats.gid);
    if (!stats.isSocket()) {
      socket.problem = `${paths.socketPath} is not a socket`;
      problems.push(`socket: ${socket.problem}`);
    } else if ((stats.mode & 0o002) !== 0) {
      // `0660` is the installed mode; the write bit for "others" is the one
      // that lets any local user connect to the root executor.
      socket.problem = `${paths.socketPath} is world-writable (mode ${socket.mode})`;
      problems.push(`socket: ${socket.problem}`);
    }
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    socket.problem =
      code === "ENOENT"
        ? `${paths.socketPath} does not exist (is muzzle-execd running?)`
        : `${paths.socketPath} cannot be inspected: ${error instanceof Error ? error.message : String(error)}`;
    problems.push(`socket: ${socket.problem}`);
  }

  // --- the unit and the service -----------------------------------------------------
  const unitPresent = exists(execdPaths.unit);
  if (!unitPresent) problems.push(`unit: ${execdPaths.unit} is missing`);
  const activeResult = exec(["systemctl", "is-active", "muzzle-execd"]);
  const active = activeResult.stdout.trim() || "unknown";
  if (active !== "active") {
    problems.push(
      `service: muzzle-execd is ${active} (${activeResult.stderr.trim() || "systemctl is-active"})`,
    );
  }

  // --- the admitted uids ------------------------------------------------------------
  const uids =
    host === null
      ? []
      : inspectAllowedUids(host.allowedUids, execdPaths, {
          read,
          ...(deps.listDir === undefined ? {} : { listDir: deps.listDir }),
        });
  if (host !== null && host.allowedUids.length === 0) {
    warnings.push("host.json admits no uid: the socket is unreachable for every agent (deny-all).");
  }
  if (host !== null && host.allowedExclaves.length === 0) {
    warnings.push("host.json allows no exclave: every grant is refused (deny-all).");
  }
  if (keys !== null && keys.keys.length === 0) {
    warnings.push("grant-keys.json pins no key: every grant is refused (deny-all).");
  }

  // --- the live probe, one allowed uid at a time ------------------------------------
  const probes: StatusReport["probes"] = [];
  const isRoot = getuid() === 0;
  for (const inspected of uids) {
    const account = inspected.account?.name ?? null;
    if (!isRoot) {
      probes.push({
        uid: inspected.uid,
        account,
        outcome: null,
        problem: "not run (root is required to become an allowed uid; re-run under sudo)",
      });
      continue;
    }
    if (socket.problem !== null) {
      probes.push({
        uid: inspected.uid,
        account,
        outcome: null,
        problem: "not run (socket is broken)",
      });
      continue;
    }
    let outcome: ProbeOutcome;
    try {
      outcome = await probeAsUid(inspected.uid, paths.socketPath);
    } catch (error) {
      // A probe that cannot even be spawned is a diagnostic, not a crash:
      // `status` must finish the report for the remaining uids.
      outcome = { ok: false, reason: error instanceof Error ? error.message : String(error) };
    }
    if (!outcome.ok) {
      problems.push(
        `probe: uid ${inspected.uid}${account === null ? "" : ` (${account})`} cannot use the ` +
          `socket — ${outcome.reason}`,
      );
    }
    probes.push({ uid: inspected.uid, account, outcome, problem: null });
  }

  return {
    version: EXECD_VERSION,
    host: { path: paths.hostPath, state: host, problem: hostProblem },
    keys: {
      path: paths.keysPath,
      kids: keys === null ? null : keys.keys.map((key) => key.kid),
      problem: keysProblem,
    },
    socket,
    uids: uids.map((inspected) => ({
      uid: inspected.uid,
      account: inspected.account?.name ?? null,
      warnings: inspected.warnings,
    })),
    probes,
    service: { unit: execdPaths.unit, unitPresent, active },
    problems,
    warnings,
  };
}

/** Renders the report the operator reads; one line per fact, no colour, no wrapping. */
export function renderStatus(report: StatusReport): string[] {
  const lines: string[] = [];
  lines.push(`muzzle-execd ${report.version} — host status`);

  lines.push(`host.json         ${report.host.path}`);
  if (report.host.state === null) {
    lines.push(`  ERROR           ${report.host.problem ?? "unreadable"}`);
  } else {
    const state = report.host.state;
    lines.push(`  hostId          ${state.hostId} (immutable)`);
    lines.push(
      `  allowedUids     ${state.allowedUids.length === 0 ? "none (deny-all)" : state.allowedUids.join(", ")}`,
    );
    lines.push(
      `  allowedExclaves ${state.allowedExclaves.length === 0 ? "none (deny-all)" : state.allowedExclaves.join(", ")}`,
    );
  }

  lines.push(`grant-keys.json   ${report.keys.path}`);
  if (report.keys.kids === null) {
    lines.push(`  ERROR           ${report.keys.problem ?? "unreadable"}`);
  } else {
    lines.push(
      `  pinned kids     ${report.keys.kids.length === 0 ? "none (deny-all)" : report.keys.kids.join(", ")}`,
    );
  }

  lines.push(`socket            ${report.socket.path}`);
  if (report.socket.present) {
    lines.push(
      `  mode            ${report.socket.mode} · owner ${report.socket.owner} · group ${report.socket.group}`,
    );
    if (report.socket.problem !== null) lines.push(`  ERROR           ${report.socket.problem}`);
  } else {
    lines.push(`  ERROR           ${report.socket.problem ?? "missing"}`);
  }

  for (const uid of report.uids) {
    lines.push(`uid ${uid.uid}${uid.account === null ? "" : ` (${uid.account})`}`);
    for (const warning of uid.warnings) lines.push(`  WARNING         ${warning}`);
  }

  for (const probe of report.probes) {
    const who = `uid ${probe.uid}${probe.account === null ? "" : ` (${probe.account})`}`;
    if (probe.problem !== null) {
      lines.push(`probe ${who}: skipped — ${probe.problem}`);
    } else if (probe.outcome === null) {
      lines.push(`probe ${who}: skipped`);
    } else if (probe.outcome.ok) {
      lines.push(
        `probe ${who}: ok — v${probe.outcome.result.version} · hostId ${probe.outcome.result.hostId} · ` +
          `kids ${probe.outcome.result.pinnedGrantKids.join(", ") || "none"}`,
      );
    } else {
      lines.push(`probe ${who}: FAILED — ${probe.outcome.reason}`);
    }
  }

  lines.push(`service           muzzle-execd ${report.service.active}`);
  lines.push(
    `unit              ${report.service.unit}${report.service.unitPresent ? "" : " (missing)"}`,
  );

  // Per-uid warnings are already inline above; this block is the host-level
  // half (deny-all lists, a stale identity) plus the verdict line.
  for (const warning of report.warnings) lines.push(`WARNING           ${warning}`);
  lines.push(
    report.problems.length === 0
      ? "verdict           ok"
      : `verdict           broken (${report.problems.length} problem(s), listed inline)`,
  );
  return lines;
}

/** Every warning the report carries: the host-level list plus each uid's. */
export function allWarnings(report: StatusReport): string[] {
  return [...report.warnings, ...report.uids.flatMap((uid) => uid.warnings)];
}

/**
 * The command: `collectStatus` → print → exit code. Warnings go to stderr too,
 * so a `status | grep -v WARNING` pipe cannot hide them from an operator
 * reading stdout only.
 */
export async function runStatus(
  paths: { hostPath: string; keysPath: string; socketPath: string },
  deps: StatusDeps = {},
): Promise<number> {
  const out = deps.out ?? ((line: string) => process.stdout.write(`${line}\n`));
  const err = deps.err ?? ((line: string) => process.stderr.write(`${line}\n`));

  const report = await collectStatus(paths, deps);
  for (const line of renderStatus(report)) out(line);
  for (const warning of allWarnings(report)) err(`WARNING: ${warning}`);

  if (report.problems.length > 0) {
    err(
      `muzzle-execd status: ${report.problems.length} problem(s); see the ERROR lines above ` +
        "(host.json, grant-keys.json, the unit, the socket or a uid's access to it).",
    );
    return 1;
  }
  return 0;
}
