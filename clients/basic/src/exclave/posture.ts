/**
 * Builds the `Attest.posture` payload from the local executor's `probe`
 * (Phase 3, `docs/design/sudo-phase-3.md` §1.3). Linux-only v1: only `linux`
 * ever touches the UDS; every other platform answers `executor.available =
 * false` without opening a socket, so the sudo gate fails closed while
 * secrets keep working.
 *
 * The function never throws: an unreachable executor is a posture fact, not
 * an error — the attestation still goes out, sudo-less.
 */

import {
  type ExclaveExecutorPosture,
  type ExclavePosture,
  isValidPosture,
  type PostureOs,
} from "@muzzle/protocol/sudo";
import type { ExecdClient } from "../execd/client";

/** The fail-closed executor shape: sudo-less, but still a valid posture. */
function unavailableExecutor(): ExclaveExecutorPosture {
  return {
    available: false,
    version: null,
    hostId: null,
    policyHash: null,
    pinnedGrantKids: [],
    callerUid: null,
  };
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
): Promise<ExclavePosture> {
  const os = toPostureOs(platform);

  if (platform !== "linux") {
    return { os, arch, executor: unavailableExecutor() };
  }

  let candidate: ExclavePosture | null = null;
  try {
    const probe = await execd.probe();
    if (probe !== null) {
      // Map only `ExclaveExecutorPosture` fields: the probe's `profiles`
      // list stays with the executor and never rides the attestation.
      candidate = {
        os,
        arch,
        executor: {
          available: probe.available,
          version: probe.version,
          hostId: probe.hostId,
          policyHash: probe.policyHash,
          pinnedGrantKids: [...probe.pinnedGrantKids],
          callerUid: probe.callerUid,
        },
      };
    }
  } catch {
    // The posture hook runs inside HELLO/ATTEST: a throwing probe must not
    // break the handshake, so every failure reads as "no executor".
    candidate = null;
  }

  if (candidate !== null && isValidPosture(candidate)) return candidate;
  return { os, arch, executor: unavailableExecutor() };
}
