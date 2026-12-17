/**
 * Builds the `Attest.posture` payload from the local executor's `probe`
 * (Phase 3, `docs/design/sudo-phase-3.md` §1.3). Linux-only: only `linux`
 * ever touches the UDS; every other platform answers `executor.available =
 * false` without opening a socket, so the sudo gate fails closed while
 * secrets keep working.
 *
 * `agentUid` is the uid this process runs as — the console prefills
 * `--sudo-gate --allow-uid <agentUid>` from it, so it is collected even when
 * the executor is missing (an unpaired host still knows who it runs as).
 *
 * The function never throws: `probe()` reads every failure mode (missing
 * socket, timeout, error frame, malformed frame) as `null`, so an
 * unreachable executor is a posture fact, not an error — the attestation
 * still goes out, sudo-less.
 */

import { DEFAULT_EXECD_VERSION_ALLOWED } from "@muzzle/protocol/execd";
import {
  type ExclaveExecutorPosture,
  type ExclavePosture,
  isValidPosture,
  type PostureOs,
} from "@muzzle/protocol/sudo";
import type { ExclaveUpdateState } from "@muzzle/protocol/update";
import type { ExecdClient } from "../execd/client";

/** The fail-closed executor shape: sudo-less, but still a valid posture. */
function unavailableExecutor(): ExclaveExecutorPosture {
  return {
    available: false,
    version: null,
    hostId: null,
    pinnedGrantKids: [],
    callerUid: null,
  };
}

/** The uid the agent process runs as; `null` where `getuid` does not exist. */
function currentAgentUid(): number | null {
  return typeof process.getuid === "function" ? process.getuid() : null;
}

/**
 * Maps `process.platform` onto the three `PostureOs` values. An unknown
 * platform reads as `linux` in the payload — the enum only has these three —
 * but it still never probes the UDS: normalization is a wire concern, not a
 * capability claim.
 */
function toPostureOs(platform: string): PostureOs {
  if (platform === "darwin") return "darwin";
  if (platform === "win32") return "win32";
  return "linux";
}

export async function collectPosture(
  execd: ExecdClient,
  platform: string = process.platform,
  arch: string = process.arch,
  agentUid: number | null = currentAgentUid(),
  execdVersionAllowed: string = DEFAULT_EXECD_VERSION_ALLOWED,
  /**
   * The self-updater's state (`stagedVersion`/`updateStatus`/`updateError`/
   * `binarySha256`). Optional and synchronous: an exclave without an updater
   * attests exactly the posture it always did.
   */
  update?: () => ExclaveUpdateState,
): Promise<ExclavePosture> {
  const os = toPostureOs(platform);
  const updateState: ExclaveUpdateState = update?.() ?? {};

  if (platform !== "linux") {
    return {
      os,
      arch,
      agentUid,
      execdVersionAllowed,
      executor: unavailableExecutor(),
      ...updateState,
    };
  }

  // `probe()` never throws — its contract maps every failure mode to null —
  // so there is no defensive branch here.
  const probe = await execd.probe();
  if (probe === null) {
    return {
      os,
      arch,
      agentUid,
      execdVersionAllowed,
      executor: unavailableExecutor(),
      ...updateState,
    };
  }

  // Map only the `ExclaveExecutorPosture` fields: the probe is the executor's
  // self-report, and v2 has no policy to attest (no `policyHash`, no
  // `profiles`). `execdVersionAllowed` comes from this binary's config, not
  // from the probe: it is the range the Hub gates the sudo gate on.
  const posture: ExclavePosture = {
    os,
    arch,
    agentUid,
    execdVersionAllowed,
    executor: {
      available: probe.available,
      version: probe.version,
      hostId: probe.hostId,
      pinnedGrantKids: [...probe.pinnedGrantKids],
      callerUid: probe.callerUid,
    },
    ...updateState,
  };
  if (isValidPosture(posture)) return posture;
  return {
    os,
    arch,
    agentUid,
    execdVersionAllowed,
    executor: unavailableExecutor(),
    ...updateState,
  };
}
