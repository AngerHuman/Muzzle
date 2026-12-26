import {
  canPostureElevate,
  compareSemVer,
  DEFAULT_EXECD_VERSION_ALLOWED,
  type ExclavePosture,
  type ExclaveSudoState,
  execdVersionSatisfies,
  parseSemVer,
} from "../shared/types";

// --- copy -------------------------------------------------------------------------

export const AUTO_APPROVE_CAPTION =
  "Auto-approve (always): every call is signed by the Hub, audited in Logs, and run as root by the host's muzzle-execd under systemd limits.";
export const NON_LINUX_CAPTION = "Sudo gate v2 supports Linux hosts with systemd only.";
export const NO_EXECD_CAPTION =
  "Run the one-line host setup below to install muzzle-execd; the installer fetches it over the binary's embedded mTLS credentials.";
export const REVOKED_CAPTION = "This exclave is revoked and cannot run sudo commands.";

// --- pure helpers ---------------------------------------------------------------------

/** The badge the posture earns, and the tone that backs it. */
export interface PostureBadge {
  tone: "active" | "warn" | "offline" | "revoked";
  label: string;
}

/**
 * The execd verdict behind the badge, once the executor is available and
 * elevatable: its own SemVer is checked against the posture's
 * `execdVersionAllowed` (absent = `"*"`) and, softly, against the latest
 * public `execd-v*` release. `outdated` blocks the sudo gate (the Hub
 * refuses with `executor_version_not_allowed`); `update-available` is a soft
 * badge only.
 */
export type ExecdStatus = "missing" | "not-ready" | "outdated" | "update-available" | "ok";

export function execdStatus(posture: ExclavePosture, latest: string | null): ExecdStatus {
  if (!posture.executor.available) return "missing";
  if (!canPostureElevate(posture)) return "not-ready";
  const version = posture.executor.version;
  const allowed = posture.execdVersionAllowed ?? DEFAULT_EXECD_VERSION_ALLOWED;
  if (version !== null && !execdVersionSatisfies(version, allowed)) return "outdated";
  if (version !== null && latest !== null && parseSemVer(latest) !== null) {
    const order = compareSemVer(latest, version);
    if (order !== null && order > 0) return "update-available";
  }
  return "ok";
}

export function postureBadge(
  sudo: ExclaveSudoState,
  revoked: boolean,
  execd: ExecdStatus,
  latest: string | null,
): PostureBadge {
  if (revoked) return { tone: "revoked", label: "Revoked" };
  const posture = sudo.posture;
  if (!posture) return { tone: "offline", label: "No posture reported (legacy binary)" };
  if (posture.os === "darwin") return { tone: "offline", label: "macOS · unsupported in v2" };
  if (posture.os === "win32") return { tone: "offline", label: "Windows · unsupported in v2" };
  const version = posture.executor.version;
  switch (execd) {
    case "missing":
      return { tone: "warn", label: "Linux · no executor detected" };
    case "not-ready":
      return { tone: "warn", label: "Linux · executor not ready" };
    case "outdated": {
      const allowed = posture.execdVersionAllowed ?? DEFAULT_EXECD_VERSION_ALLOWED;
      return {
        tone: "warn",
        label: `Linux · execd outdated (${version ?? "unknown"} not in ${allowed})`,
      };
    }
    case "update-available":
      return { tone: "warn", label: `Linux · update available (execd ${latest})` };
    case "ok":
      return {
        tone: "active",
        label: `Linux · muzzle-execd${version !== null ? ` ${version}` : ""}`,
      };
  }
}

/** What `canPostureElevate` still misses — the "executor not ready" reason list. */
export function missingElevationReasons(posture: ExclavePosture): string[] {
  const missing: string[] = [];
  if (posture.executor.hostId === null) missing.push("host identity");
  if (posture.executor.pinnedGrantKids.length === 0) missing.push("no pinned signing keys");
  if (posture.executor.callerUid === null || posture.executor.callerUid <= 0)
    missing.push("non-root caller uid");
  return missing;
}

/**
 * The one-line host activation command: `--sudo-gate` self-installs
 * muzzle-execd and registers this exclave in host.json, `--allow-uid` pins
 * the agent user from the posture. The command is secret-free — the
 * installer mints its own single-use download token over the binary's
 * embedded mTLS credentials (`sudo.execdDownloadToken`), so there is no
 * token to prefill, copy or expire; `--execd-file` is the offline fallback.
 */
export function setupCommand(agentUid: number | null): string {
  const uid = agentUid !== null ? String(agentUid) : "<uid>";
  return `sudo ./muzzle-mcp --sudo-gate --allow-uid ${uid}`;
}

/**
 * Clipboard write with the pre-async fallback: a temporary off-screen textarea
 * plus `execCommand("copy")`. Returns whether the text made it.
 */
export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Rejected or unimplemented: fall through to the textarea path.
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.opacity = "0";
    area.style.pointerEvents = "none";
    document.body.appendChild(area);
    area.select();
    const ok = typeof document.execCommand === "function" ? document.execCommand("copy") : false;
    area.remove();
    return ok;
  } catch {
    return false;
  }
}
