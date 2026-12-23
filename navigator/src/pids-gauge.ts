/**
 * cgroup pids pressure gauge (round-2 finding: zombie Firefox child
 * processes accumulated until the container's pids_limit was exhausted and
 * session opens began failing with 500).
 *
 * The navigator samples the cgroup pids controller periodically and logs a
 * structured warning when the process count approaches the limit, so
 * operators see pressure building before opens start failing. The gauge is
 * advisory only — it never blocks or taints anything — and every read is
 * best-effort: outside a cgroup-limited container (local dev) the files are
 * absent and the gauge stays silent.
 *
 * Reaping itself is handled at the container layer (compose init: true /
 * the entrypoint's tini wrap — see docker-entrypoint.sh); this module only
 * provides the operational visibility the round-2 ticket asked for.
 */
import fs from "node:fs";

/** One pids-controller sample. */
export interface PidsSample {
  current: number;
  /** Null when the controller reports "max" (unlimited). */
  max: number | null;
}

// cgroup v2 (unified) then v1 (hybrid) paths.
const CGROUP_CURRENT_PATHS = ["/sys/fs/cgroup/pids.current", "/sys/fs/cgroup/pids/pids.current"];
const CGROUP_MAX_PATHS = ["/sys/fs/cgroup/pids.max", "/sys/fs/cgroup/pids/pids.max"];

const defaultReadFile = (path: string): string => fs.readFileSync(path, "utf8");

// Handwritten parsing (AGENTS.md documented exception): these are
// OS/external kernel files (cgroupfs), not DTO-shaped structured input — the
// same exception category as /etc/passwd. A junk value reads as absent.
function parseCount(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) ? value : null;
}

function readFirst(paths: string[], readFile: (path: string) => string): string | null {
  for (const path of paths) {
    try {
      return readFile(path);
    } catch {
      // not present at this path — try the next
    }
  }
  return null;
}

/**
 * Read one pids-controller sample, trying cgroup v2 then v1. Returns null
 * when no controller file is readable (not a cgroup-limited container).
 * `readFile` is injectable for the unit tests.
 */
export function readPidsSample(
  readFile: (path: string) => string = defaultReadFile,
): PidsSample | null {
  const currentRaw = readFirst(CGROUP_CURRENT_PATHS, readFile);
  if (currentRaw === null) return null;
  const current = parseCount(currentRaw);
  if (current === null) return null;
  const maxRaw = readFirst(CGROUP_MAX_PATHS, readFile);
  const max = maxRaw === null ? null : parseCount(maxRaw);
  return { current, max };
}

/** Fraction of the pids limit in use, or null when unlimited/unknown. */
export function pidsUsage(sample: PidsSample): number | null {
  if (sample.max === null || sample.max <= 0) return null;
  return sample.current / sample.max;
}

export interface PidsGaugeOptions {
  /** Sample interval (default 60 s). */
  intervalMs?: number;
  /** Usage fraction at/above which a warning is logged (default 0.8). */
  warnThreshold?: number;
  /** Injectables for the unit tests. */
  readFile?: (path: string) => string;
}

/**
 * Start the periodic pids gauge. Logs one structured line at start (the
 * baseline) and a "navigator.pids_pressure" warning whenever a sample is at
 * or above the warn threshold. Returns a stop function. Never throws.
 */
export function startPidsGauge(
  log: (fields: Record<string, unknown>) => void,
  options: PidsGaugeOptions = {},
): () => void {
  const intervalMs = options.intervalMs ?? 60_000;
  const warnThreshold = options.warnThreshold ?? 0.8;
  const readFile = options.readFile ?? defaultReadFile;

  const sample = (): void => {
    try {
      const reading = readPidsSample(readFile);
      if (reading === null) return; // not cgroup-limited — stay silent
      const usage = pidsUsage(reading);
      if (usage !== null && usage >= warnThreshold) {
        log({
          event: "navigator.pids_pressure",
          current: reading.current,
          max: reading.max,
          usage: Math.round(usage * 1000) / 1000,
        });
      }
    } catch {
      // advisory only — never let the gauge take the supervisor down
    }
  };

  // Baseline line at start so operators can see the gauge is alive.
  try {
    const reading = readPidsSample(readFile);
    if (reading !== null) {
      log({ event: "navigator.pids", current: reading.current, max: reading.max });
    }
  } catch {
    // ignore
  }

  const timer = setInterval(sample, intervalMs);
  timer.unref?.();
  return () => clearInterval(timer);
}
